package com.example.p2p

import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.URL
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

data class GlobalEndpointInfo(
    val publicIp: String? = null,
    val publicPort: Int = 0,
    val upnpMappedPort: Int = 0,
    val natTraversalReady: Boolean = false,
    val udpListenPort: Int = 42420,
    val udpBindFallback: Boolean = false,
    val activeHolePunches: Int = 0,
    val dhtPeerCount: Int = 0,
    val publicDhtNodesCount: Int = 0,
    val publicDhtBootstrapped: Boolean = false,
    val publicDhtStatus: String = "Public BitTorrent DHT standby",
    val routeStatus: String = "Probing serverless STUN, UPnP & BitTorrent DHT...",
    /** v1.1.9 diagnostics: reflexive endpoint = publicIp:publicPort;
     *  symmetricNat null until two STUN servers have answered. */
    val symmetricNat: Boolean? = null,
    val lastStunAtMs: Long = 0L,
    val reflexiveChangeCount: Int = 0
) {
    fun diagnosticsLine(): String =
        "reflexive=${publicIp ?: "-"}:$publicPort symmetricNat=${symmetricNat ?: "unknown"} " +
            "udpListenPort=$udpListenPort udpBindFallback=$udpBindFallback " +
            "reflexiveChanges=$reflexiveChangeCount lastStunAt=$lastStunAtMs"
}

data class PeerEndpointCandidate(
    val nodeId: String,
    val displayName: String,
    val lanIp: String?,
    val lanPort: Int,
    val publicIp: String?,
    val publicPort: Int,
    val onionAddress: String?,
    val publicKeyHex: String,
    val lastHeardMs: Long = System.currentTimeMillis(),
    /**
     * True only when the integrator has authenticated this candidate at the
     * frame layer (known contact, QR exchange, signed HELLO). Candidates
     * learned from DHT lookups, PUNCH frames, or DHT_SYNC gossip are
     * unauthenticated endpoint hints and stay unverified until then; their
     * endpoint may be used for punching, never as proof of identity.
     */
    val verified: Boolean = false,
    /** True once a PUNCH/PUNCH_ACK from this peer proves the endpoint answers. */
    val reachable: Boolean = false,
    val lastPunchAckMs: Long = 0L,
    /**
     * Source endpoint of the last authenticated (signed) frame from this
     * peer — the single most trusted route: it is where the peer's live
     * socket actually was. Tried first for messages and signaling.
     */
    val lastAuthenticatedIp: String? = null,
    val lastAuthenticatedPort: Int = 0,
    val lastAuthenticatedMs: Long = 0L
)

/** Parsed RFC 5389 Binding response mapped endpoint (pure, unit-testable). */
data class StunMappedEndpoint(
    val transactionIdHex: String,
    val ip: String,
    val port: Int,
    val xorMapped: Boolean
)

/** Parsed `PUNCH` / `PUNCH_ACK` text frame (pure, unit-testable). */
data class PunchFrame(
    val nodeId: String,
    val listenPort: Int,
    val publicIp: String?,
    val publicPort: Int,
    val isAck: Boolean
)

/**
 * Standalone Global Serverless P2P Transport (Zero-Server, Zero-Domain, Tor-Optional):
 * 1. Dedicated SO_REUSEADDR UDP socket multiplexing RFC 5389 STUN, Mainline
 *    BitTorrent BEP-5 Kademlia DHT, LAN broadcast, hole-punch bursts, and
 *    realtime PCM audio frames on ONE bound port so NAT mappings match.
 * 2. UPnP IGD SSDP + SOAP AddPortMapping for automatic router port forwarding.
 * 3. Iterative BEP-5 `get_peers` + `announce_peer` rendezvous by node id via
 *    [MainlineDhtClient] — public DHT bootstrap only, no Aether server.
 *
 * Clearnet gate semantics (no separate LAN flag exists yet — the engine
 * passes `allowClearnetDht = enableLanDiscovery && !useTorSocks` at start and
 * `!torParanoid` afterwards, so this one flag currently conflates LAN
 * discovery with WAN clearnet): when clearnet is disabled the transport
 * originates no STUN/DHT/PUNCH/DHT_SYNC/LAN-broadcast traffic and replies to
 * none of it either — incoming DHT KRPC, PUNCH, PUNCH_ACK, DHT_SYNC, STUN
 * responses, and clearnet audio frames are dropped in the receive path.
 * Generic text frames (HELLO/ENCMSG/...) are still forwarded to the engine,
 * which owns frame-layer policy in paranoid mode; [sendUdpText] likewise
 * stays usable for engine-directed LAN replies. If LAN-only operation without
 * WAN is ever wanted, the integrator should add a separate LAN flag rather
 * than overloading this one.
 *
 * Honest limit: STUN + DHT + punching reach most cone-NAT peers, but CGNAT
 * and symmetric NAT usually defeat hole punching; those peers need the Tor
 * onion relay fallback. Nothing here fakes reachability — [PeerEndpointCandidate.reachable]
 * is set only by an actual PUNCH/PUNCH_ACK from the peer.
 */
class GlobalP2pTransport {

    @Volatile
    private var scope: CoroutineScope = newScope()

    private val random = SecureRandom()

    val mainlineDht = MainlineDhtClient()

    @Volatile
    private var udpSocket: DatagramSocket? = null

    @Volatile
    private var localNodeId: String = ""

    @Volatile
    private var listenPort: Int = 0

    @Volatile
    private var clearnetAllowed: Boolean = true

    private var receiveJob: Job? = null
    private var keepAliveJob: Job? = null
    private var dhtStatusJob: Job? = null

    private class PendingStun(
        val expectedServerIp: String,
        val onMapped: (String, Int) -> Unit
    )

    private val pendingStunTx = ConcurrentHashMap<String, PendingStun>()
    private val stunProbeInFlight = AtomicBoolean(false)
    private val stunKeepaliveInFlight = AtomicBoolean(false)
    /** Last STUN server that answered: keepalive reuses it (one server,
     *  one datagram per tick) instead of walking the whole list. */
    @Volatile private var lastStunServer: Pair<String, Int>? = null
    /** Engine diagnostic hook (reflexive change / symmetric NAT). */
    @Volatile var onNatDiagnostic: ((String) -> Unit)? = null

    /** DHT announce port field: reflexive when known, else bound. */
    fun announcePort(): Int = NatPolicy.announcePort(_info.value.publicPort, listenPort)
    @Volatile private var stunProbeGeneration: Long = 0L

    /** Cancel any in-flight STUN probe and allow a fresh one immediately;
     *  the abandoned probe's finally-block cannot clear the new probe's
     *  in-flight flag (generation check). */
    fun cancelStunProbe() {
        stunProbeGeneration++
        pendingStunTx.clear()
        stunProbeInFlight.set(false)
    }
    val dhtPeers = ConcurrentHashMap<String, PeerEndpointCandidate>()

    // Hole-punch burst bookkeeping: endpoint key "ip:port" -> running burst,
    // last burst start (rate limit), last PUNCH_ACK seen (early burst stop).
    private val punchBurstJobs = ConcurrentHashMap<String, Job>()
    private val lastPunchBurstAtMs = ConcurrentHashMap<String, Long>()
    private val lastPunchAckAtMs = ConcurrentHashMap<String, Long>()
    private val lastPunchAckSentAtMs = ConcurrentHashMap<String, Long>()

    private val _info = MutableStateFlow(GlobalEndpointInfo())
    val info: StateFlow<GlobalEndpointInfo> = _info.asStateFlow()

    @Volatile
    private var onPacketReceived: (suspend (rawText: String, senderIp: String, senderPort: Int) -> Unit)? = null

    @Volatile
    private var onAudioPacketReceived: ((senderNodeId: String, pcmBytes: ByteArray) -> Unit)? = null

    // Receiver forensics at the datagram layer (below the engine):
    // proves whether packets reach the socket at all.
    private val rxCounters = ConcurrentHashMap<String, AtomicLong>()
    private val rxCounterLock = Any()
    /** Datagrams we sent ourselves, heard back via broadcast/NAT
     *  reflection and dropped at the transport before forwarding. */
    private val selfEchoDropped = AtomicLong(0L)
    /** Last single-PUNCH keepalive per peer nodeId (1/peer/60s). */
    private val lastKeepalivePunchAtMs = ConcurrentHashMap<String, Long>()
    @Volatile private var lastDatagramType: String = ""
    @Volatile private var lastDatagramFrom: String = ""
    @Volatile private var lastDatagramAtMs: Long = 0L
    @Volatile private var lastDatagramDrop: String = ""
    @Volatile private var upnpControlUrl: String? = null
    @Volatile private var upnpMappedInternalPort: Int = 0

    /**
     * Counts ONE received datagram. The type is attacker-controlled
     * (anyone can UDP us arbitrary bytes), so it is sanitized before
     * it becomes a counter key or a diagnostics string: control
     * characters stripped, known protocol types allowlisted, other
     * printable types bucketed as `other`, binary garbage as
     * `binary`, and the key set hard-capped at [MAX_RX_COUNTER_KEYS]
     * so a flood of distinct types cannot grow memory or the
     * diagnostics line without bound. Callers must call this exactly
     * once per datagram (drop reason included), never once on receipt
     * and again on drop.
     */
    private fun noteDatagram(type: String, from: String, drop: String? = null) {
        val key = sanitizeCounterType(type)
        synchronized(rxCounterLock) {
            val existing = rxCounters[key]
            when {
                existing != null -> existing.incrementAndGet()
                rxCounters.size < MAX_RX_COUNTER_KEYS ->
                    rxCounters[key] = AtomicLong(1L)
                else -> rxCounters.getOrPut("other") { AtomicLong(0L) }
                    .incrementAndGet()
            }
        }
        val cleanFrom = from.filter { !it.isISOControl() }.take(48)
        lastDatagramType = key
        lastDatagramFrom = cleanFrom
        lastDatagramAtMs = System.currentTimeMillis()
        if (drop != null) {
            val cleanDrop = drop.filter { !it.isISOControl() }.take(48)
            lastDatagramDrop = "$cleanDrop type=$key from=$cleanFrom"
        }
    }

    private fun sanitizeCounterType(raw: String): String {
        val cleaned = raw.filter { !it.isISOControl() }.trim().uppercase()
        if (cleaned in KNOWN_DATAGRAM_TYPES) return cleaned
        // A plausible-but-unknown protocol word vs raw binary noise
        // (replacement chars, punctuation, non-ASCII): bucket apart so
        // "peer speaks a newer protocol" and "garbage flood" differ.
        return if (cleaned.matches(Regex("[A-Z][A-Z0-9_]{0,23}"))) "other" else "binary"
    }

    fun receiverDiagnosticsLine(): String {
        val counters = rxCounters.entries.sortedBy { it.key }
            .joinToString(",") { "${it.key}=${it.value.get()}" }
        val sock = udpSocket
        return "udp lastType=${lastDatagramType.ifBlank { "none" }} " +
            "from=${lastDatagramFrom.ifBlank { "-" }} at=$lastDatagramAtMs " +
            "bind=${sock?.localAddress?.hostAddress ?: "-"}:${sock?.localPort ?: 0} " +
            "closed=${sock?.isClosed ?: true} " +
            "lastDrop=${lastDatagramDrop.ifBlank { "none" }} " +
            "selfEcho=${selfEchoDropped.get()} " +
            "counters=${counters.ifBlank { "none" }}"
    }

    init {
        startDhtStatusCollector()
    }

    private fun newScope(): CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + CoroutineExceptionHandler { _, t -> if (t !is kotlinx.coroutines.CancellationException) android.util.Log.e("AetherTransport", "IO coroutine failed", t) })

    private fun ensureScope(): CoroutineScope {
        val current = scope
        if (current.coroutineContext[Job]?.isActive == true) return current
        val fresh = newScope()
        scope = fresh
        return fresh
    }

    private fun startDhtStatusCollector() {
        if (dhtStatusJob?.isActive == true) return
        dhtStatusJob = ensureScope().launch {
            mainlineDht.status.collect { dhtState ->
                _info.update {
                    it.copy(
                        publicDhtNodesCount = dhtState.routingNodesCount,
                        publicDhtBootstrapped = dhtState.isBootstrapped,
                        publicDhtStatus = dhtState.statusText
                    )
                }
            }
        }
    }

    fun isClearnetEnabled(): Boolean = clearnetAllowed

    /**
     * Revives anything that died while the process stayed up: a
     * cancelled scope, dead receive/keepalive/status jobs, a closed
     * socket (rebound to the known listen port), and a stale DHT
     * bootstrap. Cheap and idempotent — safe to call on every
     * foreground/service tick. No-op before the first [start] (no
     * identity/port known yet); clearnet-gated work stays gated.
     */
    fun ensureAlive() {
        val aliveScope = ensureScope()
        startDhtStatusCollector()
        val nodeId = localNodeId
        val port = listenPort
        if (nodeId.isBlank() || port <= 0) return
        var sock = udpSocket
        if (sock == null || sock.isClosed) {
            sock = runCatching { bindUdpSocket(port) }.getOrNull()
            if (sock != null) {
                udpSocket = sock
                listenPort = sock.localPort
                _info.update {
                    it.copy(
                        udpListenPort = sock.localPort,
                        udpBindFallback = sock.localPort != port
                    )
                }
                mainlineDht.configure(nodeId, { udpSocket }, clearnetAllowed)
                onNatDiagnostic?.invoke(
                    "ensureAlive rebound UDP socket on ${sock.localPort}"
                )
            }
        }
        if (receiveJob?.isActive != true) {
            receiveJob = aliveScope.launch { receiveLoop() }
        }
        if (keepAliveJob?.isActive != true) {
            keepAliveJob = aliveScope.launch { keepAliveLoop() }
        }
        if (clearnetAllowed) {
            val dht = mainlineDht.status.value
            val now = System.currentTimeMillis()
            val bootstrapStale = !dht.isBootstrapped ||
                dht.lastAnnounceAtMs == 0L ||
                now - dht.lastAnnounceAtMs > DHT_REANNOUNCE_STALE_MS ||
                (dht.bootstrapInFlight && dht.bootstrapStartedAtMs > 0L &&
                    now - dht.bootstrapStartedAtMs > DHT_BOOTSTRAP_WEDGED_MS)
            if (bootstrapStale) {
                aliveScope.launch {
                    mainlineDht.bootstrapAndAnnounceSelf(nodeId, announcePort())
                }
            }
        }
    }

    /**
     * Starts (or rebinds) the transport. Re-entry always refreshes the
     * callbacks, identity, and clearnet flag the receive/keepalive loops read
     * — the loops consult the current fields on every packet/tick instead of
     * capturing start-time values, so a restart with a new identity or port
     * never leaves stale closures answering for the old one. A socket bound
     * to a different port than [preferredPort] is closed and rebound.
     */
    fun start(
        preferredPort: Int,
        localNodeId: String,
        allowClearnetDht: Boolean = true,
        onTextFrame: suspend (rawText: String, senderIp: String, senderPort: Int) -> Unit,
        onAudioFrame: (senderNodeId: String, pcmBytes: ByteArray) -> Unit
    ): Int {
        ensureScope()
        startDhtStatusCollector()
        onPacketReceived = onTextFrame
        onAudioPacketReceived = onAudioFrame
        clearnetAllowed = allowClearnetDht
        this.localNodeId = NodeIdPolicy.canonical(localNodeId) ?: localNodeId

        val existing = udpSocket
        val sock = if (existing != null && !existing.isClosed &&
            (preferredPort <= 0 || existing.localPort == preferredPort)
        ) {
            existing
        } else {
            runCatching { existing?.close() }
            bindUdpSocket(preferredPort)
        }
        udpSocket = sock
        val boundPort = sock.localPort
        listenPort = boundPort

        mainlineDht.configure(
            localNodeId = localNodeId,
            socketProvider = { udpSocket },
            isClearnetEnabled = allowClearnetDht
        )

        _info.update { it.copy(udpListenPort = boundPort, udpBindFallback = boundPort != preferredPort) }

        if (receiveJob?.isActive != true) {
            receiveJob = scope.launch { receiveLoop() }
        }
        if (keepAliveJob?.isActive != true) {
            keepAliveJob = scope.launch { keepAliveLoop() }
        }

        if (clearnetAllowed) {
            scope.launch { refreshNatDiscovery(boundPort) }
            scope.launch { mainlineDht.bootstrapAndAnnounceSelf(localNodeId, announcePort()) }
        }

        return boundPort
    }

    private fun bindUdpSocket(preferredPort: Int): DatagramSocket {
        // v1.1.7: SO_REUSEADDR with the old socket closed first (see
        // start()) so a rebind after process/network churn cannot
        // black-hole on TIME_WAIT; bind failure still surfaces as
        // ephemeral fallback.
        fun bind(port: Int): DatagramSocket = DatagramSocket(null).apply {
            reuseAddress = true
            receiveBufferSize = 524_288
            sendBufferSize = 524_288
            bind(InetSocketAddress("0.0.0.0", port))
        }
        // v1.1.9: retry the preferred port before falling back — a
        // transient holder (previous process/socket teardown) must not
        // strand us on an ephemeral port peers never dial.
        var lastError: Exception? = null
        repeat(3) { attempt ->
            try {
                return bind(preferredPort)
            } catch (e: Exception) {
                lastError = e
                if (attempt < 2) runCatching { Thread.sleep(200L * (attempt + 1)) }
            }
        }
        Log.w(TAG, "UDP bind $preferredPort failed (${lastError?.message}); ephemeral fallback")
        _info.update { it.copy(udpBindFallback = true) }
        onNatDiagnostic?.invoke(
            "UDP bind fallback after retries: preferred=$preferredPort (${lastError?.message})"
        )
        return bind(0)
    }

    /**
     * Receive loop. Reads the current socket/callbacks/flags from fields for
     * every datagram (see [start]); when the socket is rebound the old one is
     * closed, the blocking receive throws, and the loop picks up the new one.
     */
    private suspend fun receiveLoop() {
        val buf = ByteArray(65_507)
        while (scope.coroutineContext[Job]?.isActive == true) {
            val sock = udpSocket
            if (sock == null || sock.isClosed) {
                delay(100)
                continue
            }
            try {
                val packet = DatagramPacket(buf, buf.size)
                sock.receive(packet)
                val len = packet.length
                if (len <= 0) continue
                val data = packet.data.copyOf(len)
                val senderIp = packet.address?.hostAddress ?: continue
                val senderPort = packet.port
                handleIncomingDatagram(data, len, senderIp, senderPort)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!sock.isClosed) {
                    Log.w(TAG, "UDP receive warning: ${e.message}")
                }
                delay(20)
            }
        }
    }

    private fun handleIncomingDatagram(data: ByteArray, len: Int, senderIp: String, senderPort: Int) {
        // 1. RFC 5389 STUN Binding response. Dropped outright in paranoid
        //    mode: we originate no STUN then, so nothing legitimate arrives.
        if (len >= 20 && (data[0].toInt() and 0xC0) == 0 &&
            data[4] == 0x21.toByte() && data[5] == 0x12.toByte() &&
            data[6] == 0xA4.toByte() && data[7] == 0x42.toByte()
        ) {
            noteDatagram(
                "STUN", "$senderIp:$senderPort",
                if (clearnetAllowed) null else "clearnet-gated"
            )
            if (clearnetAllowed) handleStunPacket(data, len, senderIp)
            return
        }

        // 2. Binary realtime voice audio frame: "AUD0" + 16-byte nodeId prefix + PCM16.
        //    Clearnet voice path only; silent in paranoid mode.
        if (len > 20 && data[0] == 'A'.code.toByte() && data[1] == 'U'.code.toByte() &&
            data[2] == 'D'.code.toByte() && data[3] == '0'.code.toByte()
        ) {
            val senderNodePrefix = String(data, 4, 16, Charsets.UTF_8).trim()
            val me = localNodeId
            val selfEcho = me.isNotBlank() && senderNodePrefix.length >= 16 &&
                me.startsWith(senderNodePrefix, ignoreCase = true)
            noteDatagram(
                "AUD0", "$senderIp:$senderPort",
                when {
                    selfEcho -> "self-echo"
                    !clearnetAllowed -> "clearnet-gated"
                    else -> null
                }
            )
            if (selfEcho) {
                selfEchoDropped.incrementAndGet()
                return
            }
            if (clearnetAllowed) {
                val pcm = data.copyOfRange(20, len)
                onAudioPacketReceived?.invoke(senderNodePrefix, pcm)
            }
            return
        }

        // 3. BitTorrent Mainline BEP-5 DHT KRPC ('d' dictionary). The DHT
        //    client itself enforces the paranoid gate (consumes, never replies).
        if (data[0].toInt().toChar() == 'd' &&
            mainlineDht.onIncomingUdpPacket(data, len, senderIp, senderPort)
        ) {
            noteDatagram("DHT_KRPC", "$senderIp:$senderPort")
            return
        }

        // 4. AetherMesh text protocol frame.
        val text = String(data, 0, len, Charsets.UTF_8).trim()
        if (text.isEmpty()) {
            noteDatagram("empty", "$senderIp:$senderPort", "empty-datagram")
            return
        }
        val parts = text.split("|")
        val datagramType = when {
            parts.firstOrNull() == "A2" -> parts.getOrNull(1) ?: "A2"
            else -> parts.firstOrNull()?.take(16) ?: "empty"
        }
        // Self-echo: our own broadcast/NAT-reflected frame coming back.
        // Sender field position depends on frame family: A2 carries it
        // third, the legacy control frames second. Drop here, before
        // forwarding, so the engine never processes (or replies to)
        // ourselves; counted once, with the drop reason.
        val senderField = when (parts.firstOrNull()) {
            "A2" -> parts.getOrNull(2)
            "PUNCH", "PUNCH_ACK", "DHT_SYNC", "PING", "PONG" -> parts.getOrNull(1)
            else -> null
        }?.trim()
        val me = localNodeId
        if (me.isNotBlank() && !senderField.isNullOrBlank() &&
            (NodeIdPolicy.canonical(senderField) ?: senderField.lowercase()) == me
        ) {
            selfEchoDropped.incrementAndGet()
            noteDatagram(datagramType, "$senderIp:$senderPort", "self-echo")
            return
        }
        when {
            text.startsWith("PUNCH|") || text.startsWith("PUNCH_ACK|") -> {
                // Hole-punch frames are clearnet rendezvous: in paranoid mode
                // they get no reply and teach us nothing.
                if (!clearnetAllowed) {
                    noteDatagram(datagramType, "$senderIp:$senderPort", "clearnet-gated")
                    return
                }
                noteDatagram(datagramType, "$senderIp:$senderPort")
                parsePunchFrame(text)?.let { frame ->
                    if (frame.isAck) {
                        onPunchAckReceived(frame, senderIp, senderPort)
                    } else {
                        onPunchReceived(frame, senderIp, senderPort)
                    }
                }
            }
            text.startsWith("DHT_SYNC|") -> {
                if (!clearnetAllowed) {
                    noteDatagram(datagramType, "$senderIp:$senderPort", "clearnet-gated")
                    return
                }
                // Strip any third-party display names / public keys an older
                // or hostile peer gossips before the engine sees the frame;
                // only nodeId + endpoint hints may pass, still unverified.
                val sanitized = sanitizeDhtSyncFrame(text)
                if (sanitized == null) {
                    noteDatagram(datagramType, "$senderIp:$senderPort", "dht-sync-sanitize")
                    return
                }
                noteDatagram(datagramType, "$senderIp:$senderPort")
                forwardTextFrame(sanitized, senderIp, senderPort)
            }
            else -> {
                noteDatagram(datagramType, "$senderIp:$senderPort")
                forwardTextFrame(text, senderIp, senderPort)
            }
        }
    }

    private fun forwardTextFrame(text: String, senderIp: String, senderPort: Int) {
        ensureScope().launch {
            // Handler exceptions must be visible, never swallowed: a
            // throwing frame handler looked exactly like a LAN black
            // hole (peer online, nothing arrives, no error anywhere).
            runCatching { onPacketReceived?.invoke(text, senderIp, senderPort) }
                .onFailure { e ->
                    Log.w(
                        TAG,
                        "forwardTextFrame handler failed from $senderIp:$senderPort " +
                            "type=${text.split("|").getOrNull(1) ?: "?"}: ${e.message}",
                        e
                    )
                }
        }
    }

    /**
     * Keepalive: 15s tick. Hole-punch bursts are rate-limited per peer (see
     * [punchKnownPeers]), DHT_SYNC gossip runs once a minute, STUN re-probes
     * every 2 minutes, and the DHT re-announce runs every 5 minutes — well
     * inside the 30-minute peer-store expiry on announcing nodes (retrying
     * every minute until first bootstrapped). All values are read from
     * current fields each tick.
     */
    private suspend fun keepAliveLoop() {
        var ticks = 0
        while (scope.coroutineContext[Job]?.isActive == true) {
            delay(KEEPALIVE_TICK_MS)
            ticks++
            // Per-tick guard: a throwing tick never kills keepalive.
            runCatching { keepAliveTick(ticks) }
                .onFailure { Log.w(TAG, "keepalive tick failed: ${it.message}") }
        }
    }

    private fun keepAliveTick(ticks: Int) {
            if (!clearnetAllowed) return
            val nodeId = localNodeId
            val port = listenPort
            if (nodeId.isBlank() || port <= 0) return
            punchKnownPeers(nodeId, port)
            if (ticks % 4 == 0) gossipDhtToPeers(nodeId)
            // v1.1.9: STUN keepalive EVERY tick (15s) on the shared UDP
            // socket, single server. Carrier NAT mappings die in
            // 30-60s; the old every-8-ticks (120s) probe let the
            // reflexive port churn between announces (owner: 7 DHT
            // ephemeral ports on one IP). A reflexive change found by
            // the keepalive re-announces immediately.
            scope.launch { stunKeepalive() }
            if (_info.value.publicIp == null) {
                scope.launch { probePublicStun() }
            }
            // Re-announce every 2 minutes; reflexive changes re-announce
            // immediately from the STUN path, this is the backstop.
            if (!mainlineDht.status.value.isBootstrapped || ticks % 8 == 0) {
                scope.launch { mainlineDht.bootstrapAndAnnounceSelf(nodeId, announcePort()) }
            }
    }

    /**
     * One binding request to the last STUN server that answered (first
     * server until one does), on the shared [udpSocket] so the NAT
     * mapping refreshed is the one peers dial. Updates the reflexive
     * endpoint; on change, re-announces to the DHT at once.
     */
    private suspend fun stunKeepalive() {
        if (!clearnetAllowed) return
        val sock = udpSocket ?: return
        if (sock.isClosed) return
        if (!stunKeepaliveInFlight.compareAndSet(false, true)) return
        try {
            val server = lastStunServer ?: PUBLIC_STUN_SERVERS.first()
            val mapped = stunQuery(sock, server) ?: run {
                // Server stopped answering: forget it so the next tick
                // (and the full probe) can pick another.
                if (lastStunServer == server) lastStunServer = null
                return
            }
            lastStunServer = server
            onReflexiveEndpoint(mapped, source = "stun-keepalive")
        } finally {
            stunKeepaliveInFlight.set(false)
        }
    }

    /** Single STUN binding query; null on timeout/failure. */
    private suspend fun stunQuery(
        sock: DatagramSocket,
        server: Pair<String, Int>,
        attempts: Int = 2
    ): Pair<String, Int>? {
        val serverAddr = runCatching { InetAddress.getByName(server.first) }.getOrNull()
            ?: return null
        val serverIp = serverAddr.hostAddress ?: return null
        val txId = ByteArray(12).also { random.nextBytes(it) }
        val txHex = txId.joinToString("") { "%02x".format(it) }
        val mapped = AtomicReference<Pair<String, Int>?>(null)
        pendingStunTx[txHex] = PendingStun(serverIp) { ip, p -> mapped.set(ip to p) }
        try {
            val req = buildStunBindingRequest(txId)
            var waitMs = STUN_FIRST_WAIT_MS
            var attempt = 0
            while (attempt < attempts && mapped.get() == null) {
                attempt++
                if (!clearnetAllowed || sock.isClosed) return null
                runCatching {
                    sock.send(DatagramPacket(req, req.size, serverAddr, server.second))
                }
                val deadline = System.currentTimeMillis() + waitMs
                while (mapped.get() == null && System.currentTimeMillis() < deadline) {
                    delay(25)
                }
                waitMs *= 2
            }
            return mapped.get()
        } finally {
            pendingStunTx.remove(txHex)
        }
    }

    /**
     * Record a reflexive endpoint sighting. On change: diagnostics +
     * immediate DHT re-announce (the old announced port is dead).
     */
    private fun onReflexiveEndpoint(mapped: Pair<String, Int>, source: String) {
        val old = _info.value
        val changed = NatPolicy.reflexiveChanged(
            old.publicIp, old.publicPort, mapped.first, mapped.second
        )
        _info.update {
            it.copy(
                publicIp = mapped.first,
                publicPort = mapped.second,
                natTraversalReady = true,
                lastStunAtMs = System.currentTimeMillis(),
                reflexiveChangeCount = if (changed && old.publicIp != null) {
                    it.reflexiveChangeCount + 1
                } else {
                    it.reflexiveChangeCount
                }
            )
        }
        if (changed && old.publicIp != null) {
            onNatDiagnostic?.invoke(
                "reflexive endpoint changed ${old.publicIp}:${old.publicPort} -> " +
                    "${mapped.first}:${mapped.second} ($source); re-announcing DHT " +
                    "symmetricNat=${_info.value.symmetricNat}"
            )
            val nodeId = localNodeId
            if (clearnetAllowed && nodeId.isNotBlank() && listenPort > 0) {
                scope.launch { mainlineDht.bootstrapAndAnnounceSelf(nodeId, announcePort()) }
            }
        }
    }

    fun setClearnetEnabled(enabled: Boolean, localNodeId: String?, listenPort: Int) {
        clearnetAllowed = enabled
        if (!localNodeId.isNullOrBlank()) {
            this.localNodeId = NodeIdPolicy.canonical(localNodeId) ?: localNodeId
        }
        // v1.1.8: transport listenPort only from bind (start()); a caller
        // passing telemetry's stale port previously poisoned announces.
        mainlineDht.setClearnetEnabled(enabled)
        if (!enabled) {
            // Stop originating clearnet traffic immediately; the receive path
            // gates replies. Outstanding STUN probes are abandoned.
            punchBurstJobs.values.forEach { it.cancel() }
            punchBurstJobs.clear()
            cancelStunProbe()
            _info.update {
                it.copy(
                    activeHolePunches = 0,
                    natTraversalReady = false,
                    routeStatus = "Ultra-Paranoid Tor Onion-only (clearnet DHT/STUN/punch off)"
                )
            }
        } else {
            ensureScope()
            startDhtStatusCollector()
            val nodeId = this.localNodeId
            val port = this.listenPort
            if (nodeId.isNotBlank() && port > 0) {
                scope.launch { refreshNatDiscovery(port) }
                scope.launch { mainlineDht.bootstrapAndAnnounceSelf(nodeId, announcePort()) }
            }
        }
    }

    /**
     * The default network changed (WiFi<->mobile data, VPN up/down, ...).
     * Everything learned on the old network is stale: the STUN reflexive
     * endpoint, UPnP mapping, punch rate-limit windows and pending STUN
     * transactions. Drop them and immediately re-discover + re-announce +
     * re-punch, exactly what the manual "refresh network" button did.
     */
    fun onNetworkChanged() {
        lastPunchBurstAtMs.clear()
        lastPunchAckAtMs.clear()
        lastKeepalivePunchAtMs.clear()
        cancelStunProbe()
        _info.update {
            it.copy(
                publicIp = null,
                publicPort = 0,
                symmetricNat = null,
                upnpMappedPort = 0,
                natTraversalReady = false,
                routeStatus = "Network changed — rediscovering route..."
            )
        }
        if (!clearnetAllowed) return
        val nodeId = localNodeId
        val port = listenPort
        if (port <= 0) return
        ensureScope()
        scope.launch { refreshNatDiscovery(port, nodeId.takeIf { it.isNotBlank() }) }
        if (nodeId.isNotBlank()) {
            scope.launch { mainlineDht.bootstrapAndAnnounceSelf(nodeId, announcePort()) }
            punchKnownPeers(nodeId, port)
        }
    }

    suspend fun refreshNatDiscovery(boundPort: Int, localNodeId: String? = null) {
        if (!clearnetAllowed) return
        val aliveScope = ensureScope()
        _info.update { it.copy(routeStatus = "Discovering global IP via STUN, UPnP & BitTorrent DHT...") }
        // DHT bootstrap runs IN PARALLEL with STUN/UPnP, not after
        // them: STUN walks up to 4 servers with retries and UPnP
        // blocks on SSDP/SOAP, so serializing delayed the announce
        // (the thing peers actually wait for) by seconds. The DHT
        // announce uses the reflexive port when already known and
        // re-announces on reflexive change, so it need not wait.
        if (!localNodeId.isNullOrBlank()) {
            aliveScope.launch {
                mainlineDht.bootstrapAndAnnounceSelf(localNodeId, announcePort())
            }
        }
        val stunMapped = probePublicStun()
        val upnpMapped = withContext(Dispatchers.IO) {
            runCatching { tryUpnpPortMapping(boundPort) }.getOrNull()
        }
        _info.update { cur ->
            val pubIp = stunMapped?.first ?: cur.publicIp
            val pubPort = stunMapped?.second ?: cur.publicPort
            val ready = pubIp != null || upnpMapped != null || cur.publicDhtBootstrapped
            val status = when {
                pubIp != null && upnpMapped != null -> "Global P2P + BEP-5 DHT ($pubIp:$pubPort • UPnP :$upnpMapped)"
                pubIp != null -> "Global NAT Hole-Punch + BEP-5 DHT ($pubIp:$pubPort)"
                upnpMapped != null -> "UPnP + Public DHT Active (:$upnpMapped)"
                cur.publicDhtBootstrapped -> "Public BitTorrent BEP-5 DHT Mesh Active (${cur.publicDhtNodesCount} nodes)"
                else -> "LAN Mesh Active (Probing WAN/DHT)"
            }
            cur.copy(
                publicIp = pubIp,
                publicPort = pubPort,
                upnpMappedPort = upnpMapped ?: cur.upnpMappedPort,
                natTraversalReady = ready,
                routeStatus = status
            )
        }
    }

    suspend fun resolvePeerViaPublicDht(targetNodeId: String): List<InetSocketAddress> {
        if (!clearnetAllowed) return emptyList()
        return mainlineDht.lookupPeerEndpoints(targetNodeId)
    }

    /** DHT lookup with per-endpoint vote counts (v1.1.9 ranking). */
    suspend fun resolvePeerViaPublicDhtWithVotes(
        targetNodeId: String
    ): List<Pair<InetSocketAddress, Int>> {
        if (!clearnetAllowed) return emptyList()
        return mainlineDht.lookupPeerEndpointsWithVotes(targetNodeId)
    }

    fun isUdpAlive(): Boolean = udpSocket?.isClosed == false

    /** Identity propagation (v1.1.8): canonical id to DHT + immediate
     *  re-announce on the ACTUAL bound port. */
    fun setLocalIdentity(nodeId: String, boundPort: Int, clearnet: Boolean) {
        val canon = NodeIdPolicy.canonical(nodeId) ?: nodeId
        val changed = localNodeId != canon
        localNodeId = canon
        // listenPort comes only from bind (start()); never from callers.
        val port = udpSocket?.localPort?.takeIf { it in 1..65535 } ?: listenPort
        if (changed && clearnet && port > 0) {
            mainlineDht.configure(canon, { udpSocket }, true)
            ensureScope().launch { mainlineDht.bootstrapAndAnnounceSelf(canon, announcePort()) }
        }
    }

    fun invalidateLanCandidateByPrefix(prefix: String) {
        val p = prefix.lowercase()
        dhtPeers.entries.forEach { (id, cand) ->
            if (id.startsWith(p) && cand.lanIp != null && !cand.verified) {
                dhtPeers.compute(id) { _, cur ->
                    cur?.copy(lanIp = null, lanPort = 0, reachable = false)
                }
            }
        }
    }

    fun registerPeerCandidate(candidateRaw: PeerEndpointCandidate) {
        val candidate = NodeIdPolicy.canonical(candidateRaw.nodeId)
            ?.let { candidateRaw.copy(nodeId = it) } ?: candidateRaw
        // All merging goes through EndpointPolicy: a port is only written
        // with its own IP, LAN/public fields only accept matching IP
        // classes, and a reachable mapped port is never downgraded to the
        // listen port (the v1.1.4 presence-poisoning root cause).
        dhtPeers.compute(candidate.nodeId) { _, existing ->
            EndpointPolicy.merge(existing, candidate)
        }
        _info.update { it.copy(dhtPeerCount = dhtPeers.size) }
    }

    fun sendUdpText(host: String, port: Int, text: String): Boolean {
        val sock = udpSocket ?: return false
        if (sock.isClosed || host.isBlank() || port !in 1..65535 || host.endsWith(".onion", true)) return false
        return runCatching {
            val bytes = text.toByteArray(Charsets.UTF_8)
            if (bytes.size > 60_000) { Log.w(TAG, "UDP frame oversize ${bytes.size}"); return false }
            val addr = InetAddress.getByName(host)
            sock.send(DatagramPacket(bytes, bytes.size, addr, port))
            true
        }.getOrDefault(false)
    }

    /**
     * Starts a hole-punch burst toward one endpoint: [PUNCH_BURST_COUNT]
     * PUNCH datagrams spaced [PUNCH_BURST_INTERVAL_MS] apart (~1s), so the
     * peer's simultaneous burst has many chances to cross once both NAT
     * mappings open. Stops early when a PUNCH_ACK from that endpoint arrives.
     * A second call for an endpoint already bursting is a no-op.
     */
    fun punchEndpoint(host: String, port: Int, localNodeId: String, listenPort: Int) {
        if (!clearnetAllowed || host.isBlank() || port !in 1..65535 || host.endsWith(".onion", true)) return
        // Same 60s/endpoint limit as keepalive bursts: callers retry
        // punchEndpoint on every send/presence tick, and an unlimited
        // burst per call turned that into a PUNCH flood. A network
        // change clears the windows (onNetworkChanged), so a genuinely
        // new route still punches immediately.
        startPunchBurst(
            host, port, localNodeId, listenPort,
            rateLimitMs = PUNCH_BURST_RATE_LIMIT_MS
        )
    }

    private fun startPunchBurst(
        host: String,
        port: Int,
        nodeId: String,
        listenPort: Int,
        rateLimitMs: Long
    ): Boolean {
        val key = "$host:$port"
        val now = System.currentTimeMillis()
        if (rateLimitMs > 0) {
            val last = lastPunchBurstAtMs[key] ?: 0L
            if (now - last < rateLimitMs) return false
        }
        if (punchBurstJobs[key]?.isActive == true) return false
        lastPunchBurstAtMs[key] = now
        val burstStartedAtMs = now
        lateinit var job: Job
        job = ensureScope().launch(start = kotlinx.coroutines.CoroutineStart.LAZY) {
            try {
                repeat(PUNCH_BURST_COUNT) { index ->
                    if (!clearnetAllowed) return@launch
                    if ((lastPunchAckAtMs[key] ?: 0L) > burstStartedAtMs) return@launch
                    val pub = _info.value
                    sendUdpText(host, port, buildPunchFrame(nodeId, listenPort, pub.publicIp, pub.publicPort))
                    if (index < PUNCH_BURST_COUNT - 1) delay(PUNCH_BURST_INTERVAL_MS)
                }
            } finally {
                // Remove only our own registration, never a successor burst's.
                punchBurstJobs.remove(key, job)
                updateActiveHolePunches()
            }
        }
        punchBurstJobs[key] = job
        job.start()
        updateActiveHolePunches()
        return true
    }

    private fun updateActiveHolePunches() {
        val active = punchBurstJobs.values.count { it.isActive }
        _info.update { it.copy(activeHolePunches = active) }
    }

    /** Incoming PUNCH: the peer is punching toward us — answer and record it. */
    private fun onPunchReceived(frame: PunchFrame, senderIp: String, senderPort: Int) {
        if (frame.nodeId.isBlank() || frame.nodeId == localNodeId) return
        val now = System.currentTimeMillis()
        // Classify the real source before filing it: a private source is a
        // LAN endpoint (paired with the advertised listen port), a public
        // source is the NAT-mapped endpoint (paired with the source port).
        // Never file a public IP as lanIp or a listen port as publicPort.
        val senderIsLan = EndpointPolicy.isPrivateIp(senderIp)
        // v1.1.7: prefer the real source pair over the advertised
        // public pair (advertised can be stale/poisoned; the source is
        // where the peer's live socket demonstrably is). Advertised is
        // only used when the source is LAN, and never in poison shape.
        val advertisedPublicIp = frame.publicIp?.takeIf { EndpointPolicy.isUsablePublicIp(it) }
        val advertisedPublicPort = frame.publicPort.takeIf {
            it in 1..65535 && it != EndpointPolicy.LISTEN_PORT
        } ?: 0
        registerPeerCandidate(
            PeerEndpointCandidate(
                nodeId = frame.nodeId,
                displayName = "Mesh Node ${frame.nodeId.take(6)}",
                lanIp = if (senderIsLan) senderIp else null,
                lanPort = if (senderIsLan) {
                    EndpointPolicy.LISTEN_PORT
                } else {
                    0
                },
                publicIp = if (senderIsLan) {
                    advertisedPublicIp?.takeIf { advertisedPublicPort > 0 }
                } else {
                    senderIp
                },
                publicPort = when {
                    !senderIsLan -> senderPort
                    advertisedPublicIp != null && advertisedPublicPort > 0 ->
                        advertisedPublicPort
                    else -> 0
                },
                onionAddress = null,
                publicKeyHex = "", // PUNCH is unauthenticated: no identity claim
                verified = false,
                // H4: PUNCH is unauthenticated — hint only, never
                // reachable proof and never moves a verified endpoint.
                reachable = false,
                lastPunchAckMs = now
            )
        )
        lastPunchAckAtMs["$senderIp:$senderPort"] = now
        // Reply PUNCH_ACK to the real source (rate-limited per sender so a
        // burst gets acks without turning us into a reflector).
        val senderKey = "$senderIp:$senderPort"
        val lastAckSent = lastPunchAckSentAtMs[senderKey] ?: 0L
        if (now - lastAckSent >= PUNCH_ACK_MIN_INTERVAL_MS) {
            lastPunchAckSentAtMs[senderKey] = now
            sendUdpText(senderIp, senderPort, buildPunchAckFrame(localNodeId, listenPort))
        }
        // H4: never punch an unauthenticated advertised endpoint.

    }

    /** Incoming PUNCH_ACK: our burst got through; the endpoint is reachable. */
    private fun onPunchAckReceived(frame: PunchFrame, senderIp: String, senderPort: Int) {
        if (frame.nodeId.isBlank() || frame.nodeId == localNodeId) return
        val now = System.currentTimeMillis()
        lastPunchAckAtMs["$senderIp:$senderPort"] = now
        val senderIsLan = EndpointPolicy.isPrivateIp(senderIp)
        registerPeerCandidate(
            PeerEndpointCandidate(
                nodeId = frame.nodeId,
                displayName = "Mesh Node ${frame.nodeId.take(6)}",
                lanIp = if (senderIsLan) senderIp else null,
                lanPort = if (senderIsLan) {
                    EndpointPolicy.LISTEN_PORT
                } else {
                    0
                },
                publicIp = if (senderIsLan) null else senderIp,
                publicPort = if (senderIsLan) 0 else senderPort,
                onionAddress = null,
                publicKeyHex = "", // PUNCH is unauthenticated: no identity claim
                verified = false,
                // H4: PUNCH is unauthenticated — hint only, never
                // reachable proof and never moves a verified endpoint.
                reachable = false,
                lastPunchAckMs = now
            )
        )
    }

    fun broadcastLanFrame(port: Int, text: String) {
        // LAN broadcast announces identity to the local network; it is part of
        // clearnet discovery and stays off in paranoid mode (see class doc).
        if (!clearnetAllowed) return
        val sock = udpSocket ?: return
        if (sock.isClosed) return
        if (text.length > FragPolicy.MAX_UDP_FRAME_CHARS) {
            Log.w(TAG, "broadcast frame oversize (${text.length}); caller must fragment")
            return
        }
        runCatching {
            sock.broadcast = true
            val bytes = text.toByteArray(Charsets.UTF_8)
            // Dedupe destinations: several interfaces often report the
            // same subnet broadcast, and 255.255.255.255 reaches the
            // same LAN peers as the subnet broadcast — sending to all
            // of them delivered every frame 2-3x (and our own copies
            // back as self-echo). Subnet broadcasts win; the global
            // broadcast is only the fallback when none exists.
            val subnetBroadcasts = NetworkInterface.getNetworkInterfaces()
                ?.toList().orEmpty()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.interfaceAddresses }
                .mapNotNull { it.broadcast }
                .distinctBy { it.hostAddress }
            val destinations = subnetBroadcasts.ifEmpty {
                listOf(InetAddress.getByName("255.255.255.255"))
            }
            destinations.forEach { bcast ->
                runCatching {
                    sock.send(DatagramPacket(bytes, bytes.size, bcast, port))
                }
            }
        }
    }

    fun sendUdpAudioFrame(host: String, port: Int, localNodeId: String, pcmBytes: ByteArray): Boolean {
        if (!clearnetAllowed) return false
        val sock = udpSocket ?: return false
        if (sock.isClosed || host.isBlank() || port !in 1..65535 || host.endsWith(".onion", true)) return false
        return runCatching {
            val idBytes = localNodeId.take(16).padEnd(16, ' ').toByteArray(Charsets.UTF_8)
            val out = ByteArray(4 + 16 + pcmBytes.size)
            out[0] = 'A'.code.toByte()
            out[1] = 'U'.code.toByte()
            out[2] = 'D'.code.toByte()
            out[3] = '0'.code.toByte()
            System.arraycopy(idBytes, 0, out, 4, 16)
            System.arraycopy(pcmBytes, 0, out, 20, pcmBytes.size)
            val addr = InetAddress.getByName(host)
            sock.send(DatagramPacket(out, out.size, addr, port))
            true
        }.getOrDefault(false)
    }

    /**
     * Punches every known peer endpoint. Full bursts are rate-limited per
     * endpoint ([PUNCH_BURST_RATE_LIMIT_MS]); between bursts a single PUNCH
     * keepalive refreshes the NAT mapping. Most-recently-heard peers first,
     * capped so a huge candidate table cannot flood the socket.
     */
    fun punchKnownPeers(localNodeId: String, listenPort: Int) {
        if (!clearnetAllowed) return
        val pub = _info.value
        val peers = dhtPeers.values
            .filter { it.nodeId != localNodeId }
            .sortedByDescending { it.lastHeardMs }
            .take(MAX_PUNCH_PEERS_PER_ROUND)
        val now = System.currentTimeMillis()
        for (peer in peers) {
            // Authenticated source first, LAN, public; poisoned public
            // pair skipped when an alternative exists (v1.1.7).
            val endpoints = EndpointPolicy.punchEndpoints(peer)
            var burstStarted = false
            for ((host, port) in endpoints) {
                if (startPunchBurst(
                        host, port, localNodeId, listenPort,
                        rateLimitMs = PUNCH_BURST_RATE_LIMIT_MS
                    )
                ) {
                    burstStarted = true
                }
            }
            // Mapping keepalive between bursts: ONE PUNCH to the best
            // (first) endpoint only, at most once per peer per 60s.
            // The old shape sent one per endpoint every 15s tick,
            // multiplying traffic per peer for no extra NAT benefit —
            // the mapping that matters is the best endpoint's.
            val best = endpoints.firstOrNull()
            if (!burstStarted && best != null &&
                punchBurstJobs["${best.first}:${best.second}"]?.isActive != true &&
                now - (lastKeepalivePunchAtMs[peer.nodeId] ?: 0L) >=
                KEEPALIVE_PUNCH_MIN_INTERVAL_MS
            ) {
                lastKeepalivePunchAtMs[peer.nodeId] = now
                sendUdpText(
                    best.first, best.second,
                    buildPunchFrame(localNodeId, listenPort, pub.publicIp, pub.publicPort)
                )
            }
        }
        updateActiveHolePunches()
    }

    /**
     * Gossips endpoint hints for peers we have actually heard from
     * (reachable or verified). Entries carry nodeId + public endpoint ONLY —
     * no display names, no public keys: gossip is unauthenticated plaintext,
     * and identity material must come from the authenticated frame layer, not
     * from third-party relay. Receivers must treat these as unverified hints.
     */
    private fun gossipDhtToPeers(localNodeId: String) {
        if (!clearnetAllowed || dhtPeers.isEmpty()) return
        val frame = buildDhtSyncFrame(localNodeId, dhtPeers.values.toList()) ?: return
        dhtPeers.values.forEach { peer ->
            if (peer.nodeId == localNodeId) return@forEach
            peer.publicIp?.takeIf { !it.endsWith(".onion", true) && peer.publicPort > 0 }?.let {
                sendUdpText(it, peer.publicPort, frame)
            }
            peer.lanIp?.takeIf { !it.endsWith(".onion", true) && peer.lanPort > 0 }?.let {
                sendUdpText(it, peer.lanPort, frame)
            }
        }
    }

    /**
     * RFC 5389 Binding requests against public STUN servers, in order, until
     * one answers. Each server gets up to [STUN_ATTEMPTS_PER_SERVER]
     * retransmissions of the same transaction id with growing waits, because
     * a single dropped UDP datagram must not read as "no NAT mapping".
     * Concurrent probes collapse into the one already running.
     */
    private suspend fun probePublicStun(): Pair<String, Int>? {
        if (!clearnetAllowed) return null
        val sock = udpSocket ?: return null
        if (!stunProbeInFlight.compareAndSet(false, true)) return null
        val generation = stunProbeGeneration
        try {
            // v1.1.9: query until TWO distinct servers have answered
            // (or the list runs out) so symmetric NAT is detectable:
            // same socket, different mapped endpoint per destination.
            val answers = mutableListOf<Pair<Pair<String, Int>, Pair<String, Int>>>()
            for (server in PUBLIC_STUN_SERVERS) {
                if (!clearnetAllowed || sock.isClosed || generation != stunProbeGeneration) {
                    return answers.firstOrNull()?.second
                }
                val mapped = stunQuery(sock, server, attempts = STUN_ATTEMPTS_PER_SERVER)
                    ?: continue
                lastStunServer = server
                answers.add(server to mapped)
                if (answers.size >= 2) break
            }
            val first = answers.firstOrNull()?.second ?: return null
            val second = answers.getOrNull(1)?.second
            val symmetric = NatPolicy.symmetricNat(first, second)
            if (symmetric != null && symmetric != _info.value.symmetricNat) {
                _info.update { it.copy(symmetricNat = symmetric) }
                onNatDiagnostic?.invoke(
                    "NAT type: symmetric=$symmetric reflexive=${first.first}:${first.second}" +
                        (second?.let { " second=${it.first}:${it.second}" } ?: "")
                )
            }
            onReflexiveEndpoint(first, source = "stun-probe")
            return first
        } finally {
            if (generation == stunProbeGeneration) stunProbeInFlight.set(false)
        }
    }

    private fun handleStunPacket(data: ByteArray, length: Int, senderIp: String) {
        val parsed = parseStunBindingResponse(data, length) ?: return
        val pending = pendingStunTx[parsed.transactionIdHex] ?: return
        // Only the server we asked may tell us our mapped endpoint.
        if (senderIp != pending.expectedServerIp) return
        pending.onMapped(parsed.ip, parsed.port)
    }

    private fun tryUpnpPortMapping(internalPort: Int): Int? {
        val msearch = buildString {
            append("M-SEARCH * HTTP/1.1\r\n")
            append("HOST: 239.255.255.250:1900\r\n")
            append("MAN: \"ssdp:discover\"\r\n")
            append("MX: 2\r\n")
            append("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
        }.toByteArray(Charsets.UTF_8)

        var locationUrl: String? = null
        MulticastSocket().use { ms ->
            ms.soTimeout = 1_400
            val group = InetAddress.getByName("239.255.255.250")
            ms.send(DatagramPacket(msearch, msearch.size, group, 1900))
            val respBuf = ByteArray(4096)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            runCatching {
                ms.receive(respPkt)
                val respText = String(respPkt.data, 0, respPkt.length, Charsets.UTF_8)
                locationUrl = Regex("(?im)^LOCATION:\\s*(.+)$").find(respText)?.groupValues?.get(1)?.trim()
            }
        }
        val descUrl = locationUrl ?: return null
        // H7 SSRF guard: gateway description must be on a private LAN
        // host, http only, bounded response.
        val parsedDesc = runCatching { URL(descUrl) }.getOrNull() ?: return null
        if (parsedDesc.protocol != "http" ||
            !EndpointPolicy.isUsableLanIp(parsedDesc.host)
        ) {
            Log.w(TAG, "UPnP LOCATION rejected (non-LAN): ${parsedDesc.host}")
            return null
        }
        val descXml = (URL(descUrl).openConnection() as HttpURLConnection).run {
            connectTimeout = 2_000
            readTimeout = 2_000
            try {
                inputStream.bufferedReader().use { it.readText().take(65_536) }
            } finally {
                disconnect()
            }
        }
        val controlPath = Regex(
            "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>.*?<controlURL>(.*?)</controlURL>",
            setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE)
        ).find(descXml)?.groupValues?.get(1)?.trim() ?: return null

        val baseUrl = URL(descUrl)
        val controlUrl = URL(baseUrl, controlPath)
        if (controlUrl.protocol != "http" ||
            !EndpointPolicy.isUsableLanIp(controlUrl.host)
        ) {
            Log.w(TAG, "UPnP control URL rejected: ${controlUrl.host}")
            return null
        }
        upnpControlUrl = controlUrl.toString()
        upnpMappedInternalPort = internalPort
        val localIp = resolveLocalLanIp() ?: return null

        listOf("TCP", "UDP").forEach { proto ->
            val soapBody = """
                <?xml version="1.0"?>
                <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
                  <s:Body>
                    <u:AddPortMapping xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
                      <NewRemoteHost></NewRemoteHost>
                      <NewExternalPort>$internalPort</NewExternalPort>
                      <NewProtocol>$proto</NewProtocol>
                      <NewInternalPort>$internalPort</NewInternalPort>
                      <NewInternalClient>$localIp</NewInternalClient>
                      <NewEnabled>1</NewEnabled>
                      <NewPortMappingDescription>AetherMesh P2P</NewPortMappingDescription>
                      <NewLeaseDuration>3600</NewLeaseDuration>
                    </u:AddPortMapping>
                  </s:Body>
                </s:Envelope>
            """.trimIndent()
            val conn = (controlUrl.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 2_000
                readTimeout = 2_000
                setRequestProperty("Content-Type", "text/xml; charset=\"utf-8\"")
                setRequestProperty("SOAPAction", "\"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"")
            }
            conn.outputStream.use { it.write(soapBody.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            conn.disconnect()
            if (code !in 200..299) return null
        }
        return internalPort
    }

    private fun resolveLocalLanIp(): String? {
        return runCatching {
            NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.inetAddresses.toList() }
                .firstOrNull { it is Inet4Address && !it.isLoopbackAddress }
                ?.hostAddress
        }.getOrNull()
    }

    /**
     * Stops everything: keepalive/receive loops, punch bursts, the DHT
     * client, and the transport scope itself. A later [start] recreates the
     * scope, socket, and collectors, so shutdown/start cycles are clean.
     */
    fun shutdown() {
        // Best-effort UPnP DeletePortMapping so the router hole does
        // not outlive the app (lease also expires in 1h).
        val control = upnpControlUrl
        val mappedPort = upnpMappedInternalPort
        if (control != null && mappedPort > 0) {
            Thread {
                runCatching {
                    listOf("TCP", "UDP").forEach { proto ->
                        val body = "<?xml version=\"1.0\"?>" +
                            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">" +
                            "<s:Body><u:DeletePortMapping " +
                            "xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">" +
                            "<NewRemoteHost></NewRemoteHost>" +
                            "<NewExternalPort>$mappedPort</NewExternalPort>" +
                            "<NewProtocol>$proto</NewProtocol>" +
                            "</u:DeletePortMapping></s:Body></s:Envelope>"
                        val conn = (URL(control).openConnection() as HttpURLConnection).apply {
                            requestMethod = "POST"
                            doOutput = true
                            connectTimeout = 1_500
                            readTimeout = 1_500
                            setRequestProperty("Content-Type", "text/xml; charset=\"utf-8\"")
                            setRequestProperty(
                                "SOAPAction",
                                "\"urn:schemas-upnp-org:service:WANIPConnection:1#DeletePortMapping\""
                            )
                        }
                        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
                        conn.responseCode
                        conn.disconnect()
                    }
                }
            }.start()
            upnpControlUrl = null
            upnpMappedInternalPort = 0
        }
        keepAliveJob?.cancel()
        receiveJob?.cancel()
        dhtStatusJob?.cancel()
        keepAliveJob = null
        receiveJob = null
        dhtStatusJob = null
        punchBurstJobs.values.forEach { it.cancel() }
        punchBurstJobs.clear()
        pendingStunTx.clear()
        mainlineDht.shutdown()
        runCatching { udpSocket?.close() }
        udpSocket = null
        scope.coroutineContext[Job]?.cancel()
        _info.update { it.copy(activeHolePunches = 0, natTraversalReady = false) }
    }

    companion object {
        private const val TAG = "GlobalP2pTransport"
        private const val STUN_MAGIC_COOKIE = 0x2112A442

        const val PUNCH_BURST_COUNT: Int = 5
        const val PUNCH_BURST_INTERVAL_MS: Long = 250L
        const val PUNCH_BURST_RATE_LIMIT_MS: Long = 60_000L
        private const val KEEPALIVE_PUNCH_MIN_INTERVAL_MS: Long = 60_000L
        private const val MAX_RX_COUNTER_KEYS: Int = 32
        private const val DHT_REANNOUNCE_STALE_MS: Long = 5 * 60_000L
        private const val DHT_BOOTSTRAP_WEDGED_MS: Long = 60_000L

        /** Allowlisted rx-counter keys (see noteDatagram). */
        private val KNOWN_DATAGRAM_TYPES = setOf(
            "STUN", "AUD0", "DHT_KRPC", "EMPTY",
            "PUNCH", "PUNCH_ACK", "DHT_SYNC", "PING", "PONG",
            "HELLO", "HELLO_ACK", "CONTACT_REQ", "CONTACT_ACCEPT",
            "CONTACT_DECLINE", "SECURE", "TYPING", "FRAG", "ACK",
            "SWARM_REQ", "SWARM_PIECE"
        )

        private const val PUNCH_ACK_MIN_INTERVAL_MS: Long = 100L
        private const val MAX_PUNCH_PEERS_PER_ROUND: Int = 24
        private const val KEEPALIVE_TICK_MS: Long = NatPolicy.STUN_KEEPALIVE_INTERVAL_MS
        private const val STUN_ATTEMPTS_PER_SERVER: Int = 3
        private const val STUN_FIRST_WAIT_MS: Long = 500L
        private const val MAX_GOSSIP_ENTRIES: Int = 12

        private val PUBLIC_STUN_SERVERS = listOf(
            "stun.l.google.com" to 19302,
            "stun1.l.google.com" to 19302,
            "stun.cloudflare.com" to 3478,
            "stun.stunprotocol.org" to 3478
        )

        fun buildPunchFrame(
            localNodeId: String,
            listenPort: Int,
            publicIp: String?,
            publicPort: Int
        ): String = "PUNCH|$localNodeId|$listenPort|${publicIp ?: ""}|$publicPort"

        fun buildPunchAckFrame(localNodeId: String, listenPort: Int): String =
            "PUNCH_ACK|$localNodeId|$listenPort"

        fun parsePunchFrame(text: String): PunchFrame? {
            val parts = text.split("|")
            val isAck = when (parts.firstOrNull()) {
                "PUNCH" -> false
                "PUNCH_ACK" -> true
                else -> return null
            }
            if (parts.size < 3) return null
            val nodeId = parts[1].trim()
            if (nodeId.isEmpty()) return null
            val listenPort = parts[2].toIntOrNull() ?: return null
            val publicIp = parts.getOrNull(3)?.trim()?.takeIf { it.isNotEmpty() }
            val publicPort = parts.getOrNull(4)?.toIntOrNull() ?: 0
            return PunchFrame(nodeId, listenPort, publicIp, publicPort, isAck)
        }

        /**
         * Builds a DHT_SYNC gossip frame carrying nodeId + public endpoint
         * only. The empty name/key columns keep the wire shape the engine's
         * parser expects (`nodeId,name,ip,port,publicKeyHex`) while carrying
         * no identity material. Only reachable/verified peers are gossiped,
         * so unverified hints do not amplify through the mesh.
         */
        fun buildDhtSyncFrame(localNodeId: String, candidates: List<PeerEndpointCandidate>): String? {
            val entries = candidates
                .filter {
                    it.nodeId != localNodeId &&
                        (it.reachable || it.verified) &&
                        !it.publicIp.isNullOrBlank() &&
                        it.publicPort in 1..65535 &&
                        // Never gossip the poison shape.
                        !EndpointPolicy.isPoisonPublicPair(it.publicIp, it.publicPort) &&
                        isSafeGossipField(it.nodeId) &&
                        isSafeGossipField(it.publicIp ?: "")
                }
                .take(MAX_GOSSIP_ENTRIES)
                .joinToString(";") { p -> "${p.nodeId},,${p.publicIp},${p.publicPort}," }
            if (entries.isBlank()) return null
            return "DHT_SYNC|$localNodeId|$entries"
        }

        /**
         * Rewrites an incoming DHT_SYNC frame to nodeId + endpoint only,
         * dropping any display names / public keys a peer tried to gossip
         * about third parties, and rejecting malformed rows. Returns null
         * when nothing valid remains.
         */
        fun sanitizeDhtSyncFrame(text: String): String? {
            val parts = text.split("|")
            if (parts.size < 3 || parts[0] != "DHT_SYNC") return null
            val senderNodeId = parts[1].trim()
            if (!isSafeGossipField(senderNodeId)) return null
            val rows = parts[2].split(";")
                .mapNotNull { row ->
                    val cols = row.split(",")
                    if (cols.size < 4) return@mapNotNull null
                    val nodeId = cols[0].trim()
                    val ip = cols[2].trim()
                    val port = cols[3].trim().toIntOrNull() ?: return@mapNotNull null
                    if (!isSafeGossipField(nodeId) || !isSafeGossipField(ip)) return@mapNotNull null
                    if (port !in 1..65535 || ip.endsWith(".onion", true)) return@mapNotNull null
                    // Drop poison-shape gossip rows on receipt too.
                    if (EndpointPolicy.isPoisonPublicPair(ip, port)) return@mapNotNull null
                    "$nodeId,,$ip,$port,"
                }
                .take(MAX_GOSSIP_ENTRIES)
            if (rows.isEmpty()) return null
            return "DHT_SYNC|$senderNodeId|${rows.joinToString(";")}"
        }

        private fun isSafeGossipField(value: String): Boolean =
            value.isNotBlank() && value.none { it == '|' || it == ';' || it == ',' || it.isWhitespace() }

        /** RFC 5389 Binding request: 20-byte header, no attributes. */
        fun buildStunBindingRequest(transactionId: ByteArray): ByteArray {
            require(transactionId.size == 12) { "STUN transaction id must be 12 bytes" }
            return ByteBuffer.allocate(20).apply {
                putShort(0x0001)
                putShort(0x0000)
                putInt(STUN_MAGIC_COOKIE)
                put(transactionId)
            }.array()
        }

        /**
         * Parses a Binding success response, preferring XOR-MAPPED-ADDRESS
         * (0x0020) over MAPPED-ADDRESS (0x0001) when both are present.
         * Returns null for anything that is not a well-formed IPv4 response.
         */
        fun parseStunBindingResponse(data: ByteArray, length: Int = data.size): StunMappedEndpoint? {
            if (length < 20 || length > data.size) return null
            val buf = ByteBuffer.wrap(data, 0, length)
            val msgType = buf.short.toInt() and 0xFFFF
            val msgLen = buf.short.toInt() and 0xFFFF
            val magic = buf.int
            if (msgType != 0x0101 || magic != STUN_MAGIC_COOKIE) return null
            val txId = ByteArray(12).also { buf.get(it) }
            val txHex = txId.joinToString("") { "%02x".format(it) }

            var xorMapped: StunMappedEndpoint? = null
            var plainMapped: StunMappedEndpoint? = null
            var offset = 20
            val end = (20 + msgLen).coerceAtMost(length)
            while (offset + 4 <= end) {
                val attrType = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
                val attrLen = ((data[offset + 2].toInt() and 0xFF) shl 8) or (data[offset + 3].toInt() and 0xFF)
                val valStart = offset + 4
                if (valStart + attrLen > end) break

                if ((attrType == 0x0020 || attrType == 0x0001) &&
                    attrLen >= 8 && data[valStart + 1] == 0x01.toByte()
                ) {
                    val isXor = attrType == 0x0020
                    val rawPort = ((data[valStart + 2].toInt() and 0xFF) shl 8) or
                        (data[valStart + 3].toInt() and 0xFF)
                    val port = if (isXor) rawPort xor (STUN_MAGIC_COOKIE ushr 16) else rawPort
                    val ipBytes = ByteArray(4)
                    val cookieBytes = ByteBuffer.allocate(4).putInt(STUN_MAGIC_COOKIE).array()
                    for (i in 0 until 4) {
                        val b = data[valStart + 4 + i].toInt() and 0xFF
                        ipBytes[i] = if (isXor) {
                            (b xor (cookieBytes[i].toInt() and 0xFF)).toByte()
                        } else {
                            b.toByte()
                        }
                    }
                    val ip = runCatching { InetAddress.getByAddress(ipBytes).hostAddress }.getOrNull()
                    if (!ip.isNullOrBlank() && port in 1..65535) {
                        val endpoint = StunMappedEndpoint(txHex, ip, port, isXor)
                        if (isXor) xorMapped = endpoint else plainMapped = endpoint
                    }
                }
                val paddedLen = (attrLen + 3) and 0xFFFC
                offset = valStart + paddedLen
            }
            return xorMapped ?: plainMapped
        }
    }
}
