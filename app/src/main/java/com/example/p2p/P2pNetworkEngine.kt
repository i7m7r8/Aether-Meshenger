package com.example.p2p

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log
import com.example.crypto.IdentityCrypto
import com.example.crypto.IdentityKeyMaterial
import com.example.crypto.PeerPublicKeys
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.LocalIdentityEntity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.io.PrintWriter
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class P2pEngineTelemetry(
    val isListening: Boolean = false,
    val listenPort: Int = 42420,
    val localLanIp: String = "",
    val publicIp: String? = null,
    val publicPort: Int = 0,
    val upnpMappedPort: Int = 0,
    val natTraversalReady: Boolean = false,
    val nsdAdvertising: Boolean = false,
    val nsdDiscovering: Boolean = false,
    val publicDhtNodesCount: Int = 0,
    val publicDhtBootstrapped: Boolean = false,
    val publicDhtStatus: String = "Public BitTorrent DHT standby",
    val activePooledLinks: Int = 0,
    val lastRttMs: Int = 0,
    val packetsTx: Long = 0L,
    val packetsRx: Long = 0L,
    val torSocksConnected: Boolean = false,
    val torSocksHost: String = "127.0.0.1",
    val torSocksPort: Int = 0,
    val statusBanner: String = "Serverless P2P initializing...",
    /** Last send-path diagnostic breadcrumb (release-visible, persisted). */
    val lastSendDiagnostic: String = "",
    val udpListenPort: Int = 0,
    val udpBindFallback: Boolean = false,
    val multicastLockHeld: Boolean = false,
    val acceptLoopAlive: Boolean = false,
    val heartbeatAlive: Boolean = false,
    val lastFrameRxMs: Long = 0L,
    val lastAckMs: Long = 0L,
    val lastNackReason: String = "",
    /** v1.1.9 NAT diagnostics: reflexive = publicIp:publicPort. */
    val symmetricNat: Boolean? = null,
    val reflexiveChangeCount: Int = 0,
    val lastStunAtMs: Long = 0L,
    /** Receiver diagnostics: last packet seen by the protocol layer
     *  and why the last dropped packet was dropped. */
    val lastRxType: String = "",
    val lastRxFrom: String = "",
    val lastRxAtMs: Long = 0L,
    val lastDropReason: String = "",
    val rxDropCounters: String = ""
) {
    fun natDiagnosticsLine(): String =
        "reflexive=${publicIp ?: "-"}:$publicPort symmetricNat=${symmetricNat ?: "unknown"} " +
            "udpListenPort=$udpListenPort udpBindFallback=$udpBindFallback " +
            "reflexiveChanges=$reflexiveChangeCount lastStunAt=$lastStunAtMs"

    fun receiverDiagnosticsLine(): String =
        "rx lastType=${lastRxType.ifBlank { "none" }} from=${lastRxFrom.ifBlank { "-" }} " +
            "at=$lastRxAtMs packetsRx=$packetsRx " +
            "lastDrop=${lastDropReason.ifBlank { "none" }} " +
            "drops=${rxDropCounters.ifBlank { "none" }} " +
            "tcpListen=$listenPort udpListen=$udpListenPort " +
            "acceptLoop=$acceptLoopAlive lanIp=${localLanIp.ifBlank { "-" }}"
}

/**
 * Events emitted after wire-level authentication. Every A2 frame is
 * Ed25519-signed by the sender identity key and the nodeId is bound to that
 * key (nodeId = sha256(ed25519Public).take(40)), so senderNodeId here is
 * verified, not self-asserted. Message/call payloads arrive as ratchet
 * envelopes via [SecureFrameReceived]; decryption lives in the repository.
 */
sealed interface IncomingP2pEvent {
    data class PeerDiscovered(
        val nodeId: String,
        val displayName: String,
        /** Authenticated source IP of the HELLO frame. */
        val ipAddress: String,
        /** Authenticated source (remote/NAT-mapped) port — NEVER the
         *  advertised listen port; writing the listen port into a public
         *  peer row was the v1.1.4 message-delivery root cause. */
        val port: Int,
        val publicBundle: String,
        val onionAddress: String,
        val measuredLatencyMs: Int,
        /** Advertised listen port (valid only paired with a LAN IP). */
        val listenPort: Int = 0,
        /** True when [ipAddress] is a private/LAN address. */
        val isLan: Boolean = false,
        /** True when the frame arrived over TCP: [port] is then an
         *  ephemeral client port and must NEVER be persisted as route. */
        val viaTcp: Boolean = false
    ) : IncomingP2pEvent

    data class ContactRequestReceived(
        val requestId: String,
        val senderNodeId: String,
        val displayName: String,
        val bio: String,
        val ipAddress: String,
        val port: Int,
        val publicIp: String?,
        val publicPort: Int,
        val onionAddress: String,
        val publicBundle: String,
        val listenPort: Int = 0,
        val viaTcp: Boolean = false
    ) : IncomingP2pEvent

    data class ContactRequestAccepted(
        val requestId: String,
        val peerNodeId: String,
        val displayName: String,
        val ipAddress: String,
        val port: Int,
        val publicIp: String?,
        val publicPort: Int,
        val onionAddress: String,
        val publicBundle: String,
        val listenPort: Int = 0,
        val viaTcp: Boolean = false
    ) : IncomingP2pEvent

    data class ContactRequestDeclined(
        val requestId: String,
        val peerNodeId: String,
        val viaTcp: Boolean = false
    ) : IncomingP2pEvent

    data class SecureFrameReceived(
        val senderNodeId: String,
        val senderPublicBundle: String,
        val envelopeBase64: String,
        val remoteIp: String,
        val remotePort: Int,
        val listenPort: Int = 0,
        val viaTcp: Boolean = false
    ) : IncomingP2pEvent

    data class MeshPacketReceived(
        val senderNodeId: String,
        val sealedBytes: ByteArray
    ) : IncomingP2pEvent
}

private class PooledTcpConnection(
    val key: String,
    val socket: Socket,
    val writer: PrintWriter,
    val writeMutex: Mutex = Mutex(),
    @Volatile var lastUsedMs: Long = System.currentTimeMillis()
) {
    fun isAlive(): Boolean = !socket.isClosed && socket.isConnected
    fun closeQuietly() { runCatching { socket.close() } }
}

/**
 * Serverless P2P transport. Discovery/rendezvous: public Mainline DHT
 * (BEP 5) announce/lookup under sha1("aethermesh-node-v1:" + nodeId), LAN
 * NSD + broadcast, STUN/UPnP NAT mapping, UDP hole punching, Tor v3 onion
 * fallback. No Aether server anywhere in this path.
 *
 * Wire format v2: `A2|<TYPE>|<senderNodeId>|<base64 payload>|<base64 sig>`,
 * sig = Ed25519 over `A2|<TYPE>|<senderNodeId>|<base64 payload>`. Large
 * frames fragment for UDP (`A2|FRAG|...`), whole over TCP/Tor. ACKs are
 * transport receipts only; delivery/read receipts are end-to-end inside
 * the ratchet envelope.
 */
class P2pNetworkEngine(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + CoroutineExceptionHandler { _, t -> if (t !is kotlinx.coroutines.CancellationException) android.util.Log.e("AetherP2p", "IO coroutine failed", t) })
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private var heartbeatJob: Job? = null

    val globalTransport = GlobalP2pTransport()
    val globalEndpointFlow: StateFlow<GlobalEndpointInfo> = globalTransport.info

    private val nsdManager: NsdManager? =
        context.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    /** Generation token: stale NSD callbacks from a torn-down listener
     *  must not null out / mark dead the current registration. */
    @Volatile private var nsdGeneration: Long = 0L
    @Volatile private var lastNsdRestartMs: Long = 0L
    /** Repository hook: NSD resolve = fresh LAN candidate, flush outbox. */
    @Volatile private var lanDiscoveryHandler: ((String) -> Unit)? = null
    fun setLanDiscoveryHandler(handler: (String) -> Unit) { lanDiscoveryHandler = handler }
    private val listenerMutex = Mutex()
    @Volatile private var listenerGeneration: Long = 0L
    @Volatile private var lastForegroundHealMs: Long = 0L
    /** Peers we believe already hold our bundle (peer -> learned-at ms):
     *  directed HELLO to them omits it until the entry TTL-expires
     *  (periodic re-include) or an UNKNOWN_SENDER/VERIFY_FAILED NACK
     *  from them proves they do not hold it after all. */
    private val bundleKnownPeers = ConcurrentHashMap<String, Long>()
    @Volatile private var nsdRegisteredNodeId: String? = null
    @Volatile private var nsdRegisteredPort: Int = 0
    private val nsdResolveMutex = Mutex()
    private var multicastLock: WifiManager.MulticastLock? = null
    private var watchdogJob: Job? = null
    @Volatile private var lanDiscoveryEnabled: Boolean = true

    private val _telemetry = MutableStateFlow(P2pEngineTelemetry())
    val telemetry: StateFlow<P2pEngineTelemetry> = _telemetry.asStateFlow()

    private val _events = MutableSharedFlow<IncomingP2pEvent>(extraBufferCapacity = 256)
    val events: SharedFlow<IncomingP2pEvent> = _events.asSharedFlow()

    /**
     * Emitted after an automatic network-change refresh (WiFi<->mobile
     * data etc.) so the repository can retry the outbox, re-send presence
     * heartbeats and ICE-restart any live call without user action.
     */
    private val _networkChanged = MutableSharedFlow<Unit>(extraBufferCapacity = 16)
    val networkChanged: SharedFlow<Unit> = _networkChanged.asSharedFlow()

    @Volatile private var currentIdentity: LocalIdentityEntity? = null
    @Volatile private var identityMaterial: IdentityKeyMaterial? = null
    /** Serializes identity/material swaps against signing so the
     *  nodeId<->key assertion and the signature are atomic: a frame
     *  must never carry identity B's nodeId signed with identity A's
     *  key (unverifiable at every peer, silent delivery death). */
    private val identityLock = Any()
    @Volatile private var lastIdentityMismatchDiagMs: Long = 0L
    @Volatile private var clearnetEnabled: Boolean = true

    /**
     * Presence privacy toggle (Signal-style): when false we neither send
     * HELLO heartbeats nor answer them with HELLO_ACK, so contacts see no
     * online/last-seen for us. Messaging itself is unaffected.
     */
    @Volatile private var presenceSharingEnabled: Boolean = true

    private val connectivityManager: ConnectivityManager? =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var lastFingerprint: NetworkFingerprint? = null
    @Volatile private var lastNetworkRefreshMs: Long = 0L

    private var swarmPieceProvider: (suspend (requesterNodeId: String, cid: String, pieceIndex: Int) -> String?)? = null

    /** Repository DB bundle lookup for verifyFrame fallback (peer row),
     *  so a SECURE frame is not dropped pre-ACK just because the
     *  in-memory candidate cache has an empty publicKeyHex. */
    @Volatile private var peerBundleProvider: ((String) -> String?)? = null

    /**
     * Repository SECURE handler for ACK-after-decrypt: returns true only
     * when the envelope decrypted and was handled (or was an already
     * handled duplicate). The engine ACKs on true, NACKs on false, and
     * only marks the dedup cache after success — a frame that failed to
     * decrypt can be retried instead of being ACKed-and-dropped.
     */
    @Volatile private var secureFrameHandler:
        (suspend (IncomingP2pEvent.SecureFrameReceived) -> Boolean)? = null

    /** Repository contact handler: ACK only after it persists. Returns
     *  false to NACK (sender keeps the outbox row and retries). */
    @Volatile private var contactFrameHandler:
        (suspend (IncomingP2pEvent) -> Boolean)? = null

    /** Typing indicator hook: (senderNodeId, chatId, isTyping). */
    @Volatile private var typingHandler: ((String, String, Boolean) -> Unit)? = null
    fun setTypingHandler(handler: (String, String, Boolean) -> Unit) {
        typingHandler = handler
    }

    /** Replay nonce cache + contact flood limiter + TCP conn cap. */
    private val seenNonces = ConcurrentHashMap<String, Long>()
    private val contactFrameTimes = ConcurrentHashMap<String, ArrayDeque<Long>>()
    private val tcpConnSemaphore =
        java.util.concurrent.Semaphore(FeaturePolicy.MAX_TCP_CONNS)

    /** Bounded line reader (H9): null on EOF or over-cap line. */
    private fun readLineCapped(reader: BufferedReader): String? {
        val sb = StringBuilder()
        while (true) {
            val ch = reader.read()
            if (ch == -1) return if (sb.isEmpty()) null else sb.toString()
            if (ch == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(ch.toChar())
            if (sb.length > FeaturePolicy.MAX_TCP_LINE_BYTES) return null
        }
    }

    /** Signed ACK/NACK (C4): responder Ed25519 over type|ackKey|reason|me.
     *  Identity assertion is atomic with signing (identityLock): if the
     *  material does not belong to the current identity, emit an
     *  UNSIGNED ack (legacy-compat accepted by peers) plus a counter,
     *  never a signature under the wrong key. */
    private fun signedAckFrame(type: String, ackKey: String, reason: String = ""): String {
        countAck("${type.lowercase()}-sent")
        synchronized(identityLock) {
            val me = currentIdentity?.nodeId ?: ""
            val material = identityMaterial
            val coherent = material != null && me.isNotBlank() &&
                runCatching { IdentityCrypto.nodeIdFor(material.ed25519Public) }
                    .getOrNull() == NodeIdPolicy.canonical(me)
            if (!coherent) {
                countAck("ack-unsigned-identity-divergence")
                noteIdentityMismatch("signedAckFrame type=$type")
                return "A2|$type|$me|$ackKey|$reason|"
            }
            val sig = QuantumCryptoEngine.encodeBase64(
                IdentityCrypto.sign(
                    material!!.ed25519Private,
                    "A2ACK|$type|$ackKey|$reason|$me".toByteArray(Charsets.UTF_8)
                )
            )
            return "A2|$type|$me|$ackKey|$reason|$sig"
        }
    }

    /** Throttled breadcrumb for identity/material divergence. */
    private fun noteIdentityMismatch(where: String) {
        val now = System.currentTimeMillis()
        if (now - lastIdentityMismatchDiagMs < 30_000L) return
        lastIdentityMismatchDiagMs = now
        recordSendDiagnostic(
            "identity/material divergence at $where " +
                "me=${currentIdentity?.nodeId?.take(8) ?: "-"} " +
                "material=${identityMaterial?.let {
                    runCatching { IdentityCrypto.nodeIdFor(it.ed25519Public) }
                        .getOrNull()?.take(8)
                } ?: "-"}"
        )
    }

    /** Verify a signed ACK/NACK when the responder bundle is known.
     *  Unsigned legacy ACKs are accepted (compat) but never trusted
     *  over a signed one; a present-but-invalid signature is dropped. */
    private fun ackSignatureValid(
        type: String, responderId: String?, ackKey: String,
        reason: String, sigB64: String?
    ): Boolean {
        if (sigB64.isNullOrBlank()) return true // legacy peer
        val canon = NodeIdPolicy.canonical(responderId) ?: return false
        // Try BOTH bundle sources [candidate cache, known DB row]: a
        // stale candidate bundle must not shadow the DB row and get a
        // genuine ACK dropped (same shadowing class as verifyFrame).
        val candidates = listOfNotNull(
            globalTransport.dhtPeers[canon]?.publicKeyHex,
            peerBundleProvider?.invoke(canon)
        ).filter { it.isNotBlank() && it != canon && it.length > 16 }
            .distinct()
        if (candidates.isEmpty()) return true // unknown bundle: compat
        val sig = runCatching { QuantumCryptoEngine.decodeBase64(sigB64) }
            .getOrNull() ?: return false
        return candidates.any { bundle ->
            val keys = PeerPublicKeys.decode(bundle) ?: return@any false
            IdentityCrypto.nodeIdFor(keys.ed25519Public) == canon &&
                IdentityCrypto.verify(
                    keys.ed25519Public,
                    "A2ACK|$type|$ackKey|$reason|$canon"
                        .toByteArray(Charsets.UTF_8),
                    sig
                )
        }
    }

    /** Send a typing indicator (signed ephemeral A2 frame, no ACK). */
    fun sendTyping(peerNodeId: String, host: String?, port: Int, chatId: String, isTyping: Boolean) {
        val payload = JSONObject()
            .put("chatId", chatId)
            .put("typing", isTyping)
            .put("ts", System.currentTimeMillis())
            .put("nonce", UUID.randomUUID().toString())
            .put("bundle", currentIdentity?.publicBundle ?: "")
            .put("bundleSig", bundleSignature())
            .toString()
        val frame = signFrame("TYPING", payload.toByteArray(Charsets.UTF_8)) ?: return
        val candidate = globalTransport.dhtPeers[peerNodeId]
        val endpoints = EndpointPolicy.orderedEndpoints(
            candidate, host, port, localLanIp = _telemetry.value.localLanIp
        ).take(2)
        endpoints.forEach { (h, p) -> sendUdpMaybeFragmented(h, p, frame) }
    }

    private var networkRefreshJob: Job? = null

    private val dedupCache = ConcurrentHashMap<String, Long>()

    /** Serializes breadcrumb read-modify-write (concurrent senders
     *  previously clobbered each other's persisted lines). */
    private val diagLock = Any()

    /** peerNodeId -> endpoint that most recently ACKed (winning route,
     *  persisted to the peer DB row by the repository). */
    private val lastAckEndpointByPeer = ConcurrentHashMap<String, Pair<String, Int>>()

    /** DHT resolution cache (with votes) keyed by peer; invalidated on
     *  any verified sighting and on race exhaustion (v1.1.9). */
    private data class CachedResolution(
        val atMs: Long,
        val endpointsWithVotes: List<Pair<Pair<String, Int>, Int>>
    )
    private val dhtResolutionCache = ConcurrentHashMap<String, CachedResolution>()

    /** Recently-failed endpoints, demoted 5 min (v1.1.9). */
    private val negativeEndpoints = NegativeEndpointCache()

    @Volatile private var lastGatedDropDiagMs: Long = 0L
    @Volatile private var lastWatchdogRebindMs: Long = 0L
    @Volatile private var watchdogRebindBackoffMs: Long = 45_000L
    private val lastTcpConnectDiagMs = ConcurrentHashMap<String, Long>()
    private val lastReprobeMs = ConcurrentHashMap<String, Long>()

    /** Receiver drop counters by reason (delivery forensics). */
    private val rxDropCounters =
        ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicLong>()

    private fun dropCountersLine(): String =
        rxDropCounters.entries.sortedBy { it.key }
            .joinToString(",") { "${it.key}=${it.value.get()}" }

    fun noteRx(type: String, from: String, viaTcp: Boolean) {
        _telemetry.update {
            it.copy(
                lastRxType = type,
                lastRxFrom = "$from/${if (viaTcp) "tcp" else "udp"}",
                lastRxAtMs = System.currentTimeMillis()
            )
        }
    }

    fun noteDrop(reason: String, type: String, from: String) {
        rxDropCounters.computeIfAbsent(reason) {
            java.util.concurrent.atomic.AtomicLong(0)
        }.incrementAndGet()
        _telemetry.update {
            it.copy(
                lastDropReason = "$reason type=$type from=$from",
                rxDropCounters = dropCountersLine()
            )
        }
    }

    private val ackCounters =
        ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicLong>()
    private val lastTcpOutcome = ConcurrentHashMap<String, String>()
    private val seenContactAckKeys = ConcurrentHashMap<String, Long>()

    fun countAck(kind: String) {
        ackCounters.computeIfAbsent(kind) {
            java.util.concurrent.atomic.AtomicLong(0)
        }.incrementAndGet()
    }

    fun receiverDiagnosticsLine(): String {
        val tel = _telemetry.value
        val acks = ackCounters.entries.sortedBy { it.key }
            .joinToString(",") { "${it.key}=${it.value.get()}" }
        return "bind tcp=0.0.0.0:${tel.listenPort} udp=0.0.0.0:${tel.udpListenPort} " +
            "clearnetEnabled=$clearnetEnabled " +
            "me=${currentIdentity?.nodeId?.take(8) ?: "-"} " +
            "acceptLoop=${tel.acceptLoopAlive} heartbeat=${tel.heartbeatAlive} " +
            "nsdAdv=${tel.nsdAdvertising} nsdDisc=${tel.nsdDiscovering}\n" +
            tel.receiverDiagnosticsLine() + "\n" +
            globalTransport.receiverDiagnosticsLine() + "\n" +
            "ackCounters=${acks.ifBlank { "none" }}"
    }

    fun lastAckEndpointFor(peerNodeId: String): Pair<String, Int>? =
        lastAckEndpointByPeer[peerNodeId]

    private fun invalidateDhtResolution(peerNodeId: String) {
        dhtResolutionCache.remove(peerNodeId)
    }
    /** Shared-deferred ACK registry: parallel endpoint sends / overlapping
     *  retries for one frame share a single deferred; cleanup removes only
     *  the caller's own registration. */
    private val pendingAcks = PendingAckRegistry()
    private val pendingSwarmPieces = ConcurrentHashMap<String, CompletableDeferred<String?>>()
    private val tcpPool = ConcurrentHashMap<String, PooledTcpConnection>()
    private val poolConnectMutexes = ConcurrentHashMap<String, Mutex>()
    private val fragments = ConcurrentHashMap<String, FragmentBuffer>()
    /** Completed fragId tombstones: bufferKey -> completed-at ms. */
    private val completedFragIds = ConcurrentHashMap<String, Long>()
    @Volatile private var lastFragCapDiagMs: Long = 0L
    /** HELLO verify-fail NACK rate limit: "sender|ip" -> last NACK ms. */
    private val lastHelloNackMs = ConcurrentHashMap<String, Long>()

    private class FragmentBuffer(val total: Int) {
        val parts = arrayOfNulls<String>(total)
        @Volatile var received = 0
        val createdAt = System.currentTimeMillis()
        /** Expiry runs from the LAST fragment, not creation. */
        @Volatile var lastFragmentAt = createdAt
    }

    init {
        globalTransport.onNatDiagnostic = { line -> recordSendDiagnostic(line) }
        // Hydrate persisted breadcrumbs at startup so the last send
        // diagnostic survives process death in telemetry immediately,
        // not only after the next send attempt.
        runCatching {
            val lines = sendDiagnostics()
            if (lines.isNotEmpty()) {
                _telemetry.update { it.copy(lastSendDiagnostic = lines.last()) }
            }
        }
        scope.launch {
            globalTransport.info.collect { nat ->
                _telemetry.update { cur ->
                    cur.copy(
                        publicIp = nat.publicIp,
                        publicPort = nat.publicPort,
                        upnpMappedPort = nat.upnpMappedPort,
                        natTraversalReady = nat.natTraversalReady,
                        publicDhtNodesCount = nat.publicDhtNodesCount,
                        publicDhtBootstrapped = nat.publicDhtBootstrapped,
                        publicDhtStatus = nat.publicDhtStatus,
                        symmetricNat = nat.symmetricNat,
                        reflexiveChangeCount = nat.reflexiveChangeCount,
                        lastStunAtMs = nat.lastStunAtMs,
                        udpBindFallback = nat.udpBindFallback || cur.udpBindFallback,
                        activePooledLinks = tcpPool.size,
                        statusBanner = if (cur.torSocksPort > 0 && cur.torSocksConnected) {
                            cur.statusBanner
                        } else {
                            nat.routeStatus
                        }
                    )
                }
            }
        }
    }

    fun setSwarmPieceProvider(provider: suspend (requesterNodeId: String, cid: String, pieceIndex: Int) -> String?) {
        swarmPieceProvider = provider
    }

    fun setPeerBundleProvider(provider: (String) -> String?) {
        peerBundleProvider = provider
    }

    fun setSecureFrameHandler(
        handler: suspend (IncomingP2pEvent.SecureFrameReceived) -> Boolean
    ) {
        secureFrameHandler = handler
    }

    fun setContactFrameHandler(handler: suspend (IncomingP2pEvent) -> Boolean) {
        contactFrameHandler = handler
    }

    fun lastNackReasonFor(ackKey: String): String? = pendingAcks.nackReason(ackKey)

    /**
     * Foreground self-heal: re-HELLO, re-announce, restart dead loops.
     * v1.1.8: debounced (the FGS loop called this continuously, tearing
     * down NSD and flooding broadcasts). NSD restarts at most every
     * 60s here; the watchdog reprobes periodically regardless.
     */
    fun onAppForeground() {
        val nowFg = System.currentTimeMillis()
        if (nowFg - lastForegroundHealMs < 5_000L) return
        lastForegroundHealMs = nowFg
        runCatching { acquireMulticastLock() }
        val me = currentIdentity
        if (me != null && (acceptJob?.isActive != true || serverSocket?.isClosed == true)) {
            recordSendDiagnostic("foreground self-heal: restarting dead accept loop")
            startTcpAndUdpServers(me, allowClearnetDht = clearnetEnabled)
        }
        // NSD registrations die silently in background (interface
        // changes, OEM mDNS kills): restart discovery+advertising on
        // every foreground so same-WiFi peers are found again.
        if (me != null && lanDiscoveryEnabled && clearnetEnabled &&
            nowFg - lastNsdRestartMs >= 60_000L
        ) {
            lastNsdRestartMs = nowFg
            runCatching {
                stopNsd()
                startNsd(me, _telemetry.value.listenPort)
            }.onFailure {
                recordSendDiagnostic("foreground NSD restart failed: ${it.message}")
            }
        }
        if (heartbeatJob?.isActive != true) startHeartbeatLoop()
        scope.launch {
            runCatching { refreshGlobalNat() }
            runCatching { broadcastLanAnnounce() }
            _networkChanged.tryEmit(Unit)
        }
    }

    private fun acquireMulticastLock() {
        if (multicastLock?.isHeld == true) return
        runCatching {
            val wifi = context.applicationContext
                .getSystemService(Context.WIFI_SERVICE) as? WifiManager
            val lock = wifi?.createMulticastLock("aether-lan-discovery")?.apply {
                setReferenceCounted(false)
                acquire()
            }
            multicastLock = lock
            _telemetry.update { it.copy(multicastLockHeld = lock?.isHeld == true) }
        }.onFailure { Log.w(TAG, "MulticastLock failed: ${it.message}") }
    }

    private fun releaseMulticastLock() {
        runCatching { if (multicastLock?.isHeld == true) multicastLock?.release() }
        multicastLock = null
        _telemetry.update { it.copy(multicastLockHeld = false) }
    }

    /**
     * Persisted send-path breadcrumbs (release-visible, not Log): stage,
     * endpoints tried, per-endpoint result, ACK timeout, DHT fallback.
     * Surfaced in telemetry and kept across process death for support.
     */
    fun recordSendDiagnostic(stage: String) {
        // M6: redact full nodeIds in persisted breadcrumbs.
        val redacted = stage.replace(Regex("[0-9a-f]{40}")) {
            it.value.take(8) + "…"
        }
        val line = "${System.currentTimeMillis()} $redacted"
        _telemetry.update { it.copy(lastSendDiagnostic = line) }
        synchronized(diagLock) {
            runCatching {
                val prefs = context.getSharedPreferences(SEND_DIAG_PREFS, Context.MODE_PRIVATE)
                val prev = prefs.getString(SEND_DIAG_KEY, "") ?: ""
                val lines = (prev.split("\n").filter { it.isNotBlank() } + line).takeLast(50)
                prefs.edit().putString(SEND_DIAG_KEY, lines.joinToString("\n")).apply()
            }
        }
    }

    fun sendDiagnostics(): List<String> = synchronized(diagLock) {
        runCatching {
            context.getSharedPreferences(SEND_DIAG_PREFS, Context.MODE_PRIVATE)
                .getString(SEND_DIAG_KEY, "")?.split("\n")?.filter { it.isNotBlank() }
                ?: emptyList()
        }.getOrDefault(emptyList())
    }

    /** Breadcrumbs mentioning one peer (per-peer diagnostics view). */
    fun sendDiagnosticsForPeer(peerNodeId: String): List<String> =
        DiagnosticsPolicy.breadcrumbsForPeer(peerNodeId, sendDiagnostics())

    private fun recordGatedDropDiagnostic(what: String, remoteIp: String, remotePort: Int) {
        noteDrop("clearnet-gated", what, "$remoteIp:$remotePort")
        val now = System.currentTimeMillis()
        if (now - lastGatedDropDiagMs < 30_000L) return
        lastGatedDropDiagMs = now
        recordSendDiagnostic(
            "gated-drop $what from $remoteIp:$remotePort clearnetEnabled=$clearnetEnabled"
        )
    }

    /**
     * Re-probe a peer before a timer outbox pass that has entries at
     * attempts>=4: signed HELLO to its known endpoints, LAN broadcast,
     * and NSD restart if discovery/advertising look dead. Throttled
     * per peer so the cure is not another hammer.
     */
    fun reprobePeer(peerNodeId: String, host: String?, port: Int) {
        if (!clearnetEnabled) return
        val now = System.currentTimeMillis()
        if (now - (lastReprobeMs[peerNodeId] ?: 0L) < 30_000L) return
        lastReprobeMs[peerNodeId] = now
        recordSendDiagnostic("re-probe peer=$peerNodeId before timer outbox pass")
        sendPresenceHello(peerNodeId, host, port)
        broadcastLanAnnounce()
        val me = currentIdentity
        val nsdDead = registrationListener == null || discoveryListener == null ||
            (!_telemetry.value.nsdAdvertising && !_telemetry.value.nsdDiscovering)
        if (me != null && lanDiscoveryEnabled && nsdDead) {
            recordSendDiagnostic("re-probe: NSD dead, restarting")
            runCatching {
                stopNsd()
                startNsd(me, _telemetry.value.listenPort)
            }
        }
    }

    fun setIdentityMaterial(material: IdentityKeyMaterial) {
        synchronized(identityLock) {
            identityMaterial = material
            cachedBundleSig = null
        }
    }

    /**
     * v1.1.8 identity propagation: identity changes reach transport/DHT
     * immediately (canonical nodeId + actual listen port) with a fresh
     * announce, instead of DHT continuing under the old identity until
     * the next keepalive tick.
     */
    fun setLocalIdentity(identity: LocalIdentityEntity) {
        val canon = NodeIdPolicy.canonical(identity.nodeId) ?: identity.nodeId
        val changed = synchronized(identityLock) {
            val wasChanged = currentIdentity?.nodeId != canon
            currentIdentity =
                if (canon == identity.nodeId) identity else identity.copy(nodeId = canon)
            cachedBundleSig = null
            wasChanged
        }
        val port = _telemetry.value.listenPort
        globalTransport.setLocalIdentity(canon, port, clearnetEnabled)
        if (changed) {
            bundleKnownPeers.clear()
            dhtResolutionCache.clear()
            if (lanDiscoveryEnabled && clearnetEnabled) {
                stopNsd(); startNsd(currentIdentity!!, port)
            }
            broadcastLanAnnounce()
        }
    }

    /** (bundleHash, sig): keyed by the BUNDLE HASH, not nodeId, so a
     *  bundle rotation under the same nodeId can never serve a stale
     *  signature. Cleared on every identity/material set. */
    @Volatile private var cachedBundleSig: Pair<String, String>? = null

    fun bundleSignature(): String {
        synchronized(identityLock) {
            val material = identityMaterial ?: return ""
            val me = currentIdentity ?: return ""
            if (runCatching { IdentityCrypto.nodeIdFor(material.ed25519Public) }
                    .getOrNull() != NodeIdPolicy.canonical(me.nodeId)
            ) {
                countAck("bundle-sig-identity-divergence")
                noteIdentityMismatch("bundleSignature")
                return ""
            }
            val key = QuantumCryptoEngine.sha256Hex(me.publicBundle)
            cachedBundleSig?.takeIf { it.first == key }?.let { return it.second }
            val sig = runCatching { IdentityCrypto.bundleSignature(material) }
                .getOrDefault("")
            if (sig.isNotBlank()) cachedBundleSig = key to sig
            return sig
        }
    }

    fun signFrame(type: String, payload: ByteArray): String? {
        // Atomic identity assertion before signing: snapshot + assert +
        // sign under identityLock so a concurrent identity swap cannot
        // produce a frame signed with another identity's key.
        synchronized(identityLock) {
            val me = currentIdentity ?: return null
            val material = identityMaterial ?: return null
            if (runCatching { IdentityCrypto.nodeIdFor(material.ed25519Public) }
                    .getOrNull() != NodeIdPolicy.canonical(me.nodeId)
            ) {
                countAck("sign-identity-divergence")
                noteIdentityMismatch("signFrame type=$type")
                return null
            }
            val payloadB64 = QuantumCryptoEngine.encodeBase64(payload)
            val head = "A2|$type|${me.nodeId}|$payloadB64"
            val sig = IdentityCrypto.sign(
                material.ed25519Private, head.toByteArray(Charsets.UTF_8)
            )
            return "$head|${QuantumCryptoEngine.encodeBase64(sig)}"
        }
    }

    fun setPresenceSharingEnabled(enabled: Boolean) {
        presenceSharingEnabled = enabled
    }

    fun isPresenceSharingEnabled(): Boolean = presenceSharingEnabled

    fun startNode(identity: LocalIdentityEntity, enableLanDiscovery: Boolean, useTorSocks: Boolean) {
        synchronized(identityLock) {
            currentIdentity = NodeIdPolicy.canonical(identity.nodeId)
                ?.let { identity.copy(nodeId = it) } ?: identity
            cachedBundleSig = null
        }
        lanDiscoveryEnabled = enableLanDiscovery
        // useTorSocks here is the paranoid flag from the repository:
        // clearnet state must be set from it at start, not only when
        // updateTorEndpoint later runs (v1.1.7 sticky-Tor fix).
        val wasClearnet = clearnetEnabled
        clearnetEnabled = !useTorSocks
        if (wasClearnet != clearnetEnabled) {
            globalTransport.setClearnetEnabled(
                enabled = clearnetEnabled,
                localNodeId = identity.nodeId,
                listenPort = _telemetry.value.listenPort
            )
        }
        acquireMulticastLock()
        startNetworkMonitor()
        startWatchdog()
        if (acceptJob == null || acceptJob?.isActive != true) {
            startTcpAndUdpServers(identity, allowClearnetDht = clearnetEnabled)
        }
        val lanIp = resolveLocalIpv4()
        _telemetry.update {
            it.copy(
                localLanIp = lanIp,
                statusBanner = if (useTorSocks && it.torSocksPort > 0) {
                    "Tor SOCKS5 :${it.torSocksPort} active"
                } else if (it.publicIp != null) {
                    "Global P2P + BEP-5 DHT online (${it.publicIp}:${it.publicPort})"
                } else {
                    "Serverless P2P listening on $lanIp:${it.listenPort}"
                }
            )
        }
        if (enableLanDiscovery && clearnetEnabled) {
            startNsd(identity, _telemetry.value.listenPort)
            broadcastLanAnnounce()
        } else {
            stopNsd()
        }
    }

    private fun helloFrame(type: String = "HELLO", includeBundle: Boolean = true): String? {
        val me = currentIdentity ?: return null
        val payload = JSONObject()
            .put("name", me.displayName)
            .put("port", _telemetry.value.listenPort)
            .put("onion", me.onionAddress)
        // v1.1.8 HELLO shrink: the ~1.7KB bundle forced UDP fragmentation
        // on every heartbeat/broadcast. Directed HELLOs to peers that
        // already hold our bundle omit it (verify falls back to their
        // stored bundle); broadcasts/first contact include it + sig.
        if (includeBundle) {
            payload.put("bundle", me.publicBundle)
            bundleSignature().takeIf { it.isNotBlank() }?.let { payload.put("bundleSig", it) }
        }
        return signFrame(type, payload.toString().toByteArray(Charsets.UTF_8))
    }

    /** Directed HELLO: bundle omitted only while the peer's
     *  bundleKnown entry is fresh; TTL expiry re-includes it
     *  periodically so a peer that lost our bundle relearns it. */
    private fun helloFrameForPeer(peerNodeId: String, type: String = "HELLO"): String? {
        val canon = NodeIdPolicy.canonical(peerNodeId) ?: peerNodeId
        val learnedAt = bundleKnownPeers[canon]
        val known = learnedAt != null &&
            System.currentTimeMillis() - learnedAt < FeaturePolicy.BUNDLE_KNOWN_TTL_MS
        if (learnedAt != null && !known) bundleKnownPeers.remove(canon, learnedAt)
        return helloFrame(type, includeBundle = !known)
    }

    private fun broadcastLanAnnounce() {
        val frame = helloFrame() ?: return
        scope.launch {
            runCatching {
                val port = _telemetry.value.listenPort
                // HELLO carries the full bundle (>1 MTU): fragment it.
                val frames = if (FragPolicy.needsFragment(frame)) {
                    val fragId = FragPolicy.fragIdFor(frame)
                    val chunks = FragPolicy.chunk(frame)
                    chunks.mapIndexed { idx, chunk ->
                        FragPolicy.buildFrag(currentIdentity?.nodeId ?: "", fragId, idx, chunks.size, chunk)
                    }
                } else listOf(frame)
                frames.forEach { f ->
                    globalTransport.broadcastLanFrame(42420, f)
                    if (port != 42420) globalTransport.broadcastLanFrame(port, f)
                }
            }.onFailure { Log.w(TAG, "broadcastLanAnnounce failed: ${it.message}") }
        }
    }

    fun refreshGlobalNat() {
        val port = _telemetry.value.listenPort
        scope.launch {
            globalTransport.refreshNatDiscovery(port, currentIdentity?.nodeId)
            currentIdentity?.let {
                globalTransport.punchKnownPeers(it.nodeId, port)
                broadcastLanAnnounce()
            }
        }
    }

    // ---------- auto-reconnect on network change ----------

    private fun fingerprintOf(network: Network?, caps: NetworkCapabilities?): NetworkFingerprint? {
        if (network == null) return null
        return NetworkFingerprint(
            // Unsigned: a negative hashCode previously read as "no
            // network" (isUsable requires >= 0) and suppressed refresh.
            networkId = network.toString().hashCode().toLong() and 0xFFFFFFFFL,
            hasWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true,
            hasCellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true,
            hasEthernet = caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true,
            hasVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true,
            validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            hasInternet = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
        )
    }

    /**
     * Watches the default network. This is the fix for "works on WiFi, on
     * mobile data only after pressing refresh network": previously nothing
     * re-ran STUN/DHT-announce/hole-punch when the network changed, so our
     * announced endpoint and every cached peer route pointed at the old
     * network. Now any material change triggers the full refresh
     * automatically (see [ReconnectPolicy]).
     */
    private fun startNetworkMonitor() {
        val cm = connectivityManager ?: return
        if (networkCallback != null) return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = evaluateNetwork()
            override fun onLost(network: Network) = evaluateNetwork()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                evaluateNetwork()
        }
        networkCallback = callback
        // Seed the fingerprint BEFORE registering: registration fires an
        // immediate callback for the current network, and seeding after
        // registration raced it into a spurious full refresh.
        lastFingerprint = fingerprintOf(
            cm.activeNetwork,
            cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        )
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                cm.registerDefaultNetworkCallback(callback)
            } else {
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build()
                cm.registerNetworkCallback(request, callback)
            }
        }.onFailure {
            Log.w(TAG, "Network monitor registration failed: ${it.message}")
            networkCallback = null
        }
    }

    private fun evaluateNetwork() {
        val cm = connectivityManager ?: return
        val active = cm.activeNetwork
        val current = fingerprintOf(active, active?.let { cm.getNetworkCapabilities(it) })
        val action = ReconnectPolicy.decide(lastFingerprint, current)
        lastFingerprint = current
        when (action) {
            ReconnectAction.NONE -> Unit
            ReconnectAction.WENT_OFFLINE -> {
                _telemetry.update {
                    it.copy(
                        natTraversalReady = false,
                        publicIp = null,
                        publicPort = 0,
                        statusBanner = "Offline — will auto-reconnect when a network returns"
                    )
                }
            }
            ReconnectAction.FULL_REFRESH -> {
                // Trailing-edge debounce: handover fires several callbacks
                // in a burst; the LAST state must still refresh. Dropping
                // a refresh inside the window lost needed re-announces.
                val now = System.currentTimeMillis()
                val elapsed = now - lastNetworkRefreshMs
                networkRefreshJob?.cancel()
                if (elapsed >= NETWORK_REFRESH_DEBOUNCE_MS) {
                    lastNetworkRefreshMs = now
                    scope.launch { performNetworkRefresh() }
                } else {
                    networkRefreshJob = scope.launch {
                        delay(NETWORK_REFRESH_DEBOUNCE_MS - elapsed)
                        lastNetworkRefreshMs = System.currentTimeMillis()
                        performNetworkRefresh()
                    }
                }
            }
        }
    }

    private suspend fun performNetworkRefresh() {
        // Evict only dead pooled sockets; healthy pooled TCP links survive
        // a refresh (closing the whole pool forced cold reconnects and
        // lost in-flight ACK paths on every handover callback burst).
        tcpPool.entries.removeIf { (key, conn) ->
            val dead = !conn.isAlive()
            if (dead) {
                conn.closeQuietly()
                lastTcpOutcome.remove(key)
            }
            dead
        }
        _telemetry.update {
            it.copy(
                activePooledLinks = tcpPool.size,
                localLanIp = resolveLocalIpv4(),
                statusBanner = "Network changed — auto-reconnecting..."
            )
        }
        dhtResolutionCache.clear()
        globalTransport.onNetworkChanged()
        currentIdentity?.let { me ->
            if (clearnetEnabled) {
                // NSD registrations are bound to the old network's
                // interfaces: stop + start, never just start.
                stopNsd()
                startNsd(me, _telemetry.value.listenPort)
                broadcastLanAnnounce()
            }
        }
        // Let the route settle, then tell the repository to retry the
        // outbox / presence / call ICE restart on the fresh network.
        delay(1_500)
        _networkChanged.tryEmit(Unit)
    }

    /**
     * Sends one signed HELLO presence heartbeat to a known peer endpoint
     * (and punches first so the NAT mapping is open). No-op when presence
     * sharing is off or in Tor-paranoid mode (clearnet disabled).
     */
    fun sendPresenceHello(peerNodeId: String, host: String?, port: Int) {
        if (!presenceSharingEnabled || !clearnetEnabled) return
        val canon = NodeIdPolicy.canonical(peerNodeId) ?: peerNodeId
        val hello = helloFrameForPeer(canon) ?: return
        val me = currentIdentity ?: return
        scope.launch {
            val candidate = globalTransport.dhtPeers[canon]
            val endpoints = EndpointPolicy.orderedEndpoints(candidate, host, port, localLanIp = _telemetry.value.localLanIp)
            for ((h, p) in endpoints) {
                globalTransport.punchEndpoint(h, p, me.nodeId, _telemetry.value.listenPort)
                sendUdpMaybeFragmented(h, p, hello)
            }
            // TCP HELLO fallback (v1.1.8): UDP broadcast/fragment loss on
            // same WiFi must not make a present peer invisible; one TCP
            // HELLO to the best LAN endpoint (reply = HELLO_ACK).
            endpoints.firstOrNull { EndpointPolicy.isUsableLanIp(it.first) }?.let { (h, p) ->
                runCatching { sendPeerFrame(h, p, hello, false) }
            }
        }
    }

    fun registerKnownPeer(candidateRaw: PeerEndpointCandidate) {
        val candidate = NodeIdPolicy.canonical(candidateRaw.nodeId)
            ?.let { candidateRaw.copy(nodeId = it) } ?: candidateRaw
        if (candidate.verified) invalidateDhtResolution(candidate.nodeId)
        globalTransport.registerPeerCandidate(candidate)
        currentIdentity?.let { me ->
            scope.launch { globalTransport.punchKnownPeers(me.nodeId, _telemetry.value.listenPort) }
        }
    }

    fun updateIdentity(identity: LocalIdentityEntity) = setLocalIdentity(identity)

    fun updateTorEndpoint(
        torParanoid: Boolean,
        torSocksBridge: Boolean,
        socksHost: String,
        socksPort: Int,
        torBootstrapped: Boolean
    ) {
        clearnetEnabled = !torParanoid
        globalTransport.setClearnetEnabled(
            enabled = !torParanoid,
            localNodeId = currentIdentity?.nodeId,
            listenPort = _telemetry.value.listenPort
        )
        if (torParanoid) {
            stopNsd()
            tcpPool.values.forEach { it.closeQuietly() }
            tcpPool.clear()
            lastTcpOutcome.clear()
        } else {
            currentIdentity?.let { startNsd(it, _telemetry.value.listenPort) }
        }
        _telemetry.update {
            val activeSocks = torSocksBridge && socksPort > 0
            val nat = globalTransport.info.value
            it.copy(
                torSocksHost = socksHost,
                torSocksPort = socksPort,
                torSocksConnected = activeSocks && torBootstrapped,
                activePooledLinks = tcpPool.size,
                statusBanner = when {
                    torParanoid && activeSocks && torBootstrapped -> "Tor onion-only mode ready"
                    torParanoid && activeSocks -> "Bootstrapping Tor circuit..."
                    torParanoid -> "Tor onion-only mode (clearnet locked)"
                    nat.publicIp != null -> "Global P2P + BEP-5 DHT (${nat.publicIp}:${nat.publicPort})"
                    else -> "Serverless P2P mesh (${it.localLanIp}:${it.listenPort})"
                }
            )
        }
    }

    /**
     * Listener (re)bind, generation-guarded (v1.1.8): concurrent
     * watchdog/foreground/network restarts previously raced — the old
     * job could close the NEW socket via the shared field, or two jobs
     * bound ephemeral fallbacks while telemetry claimed the listen
     * port. Now: mutex-serialized generation bump, old job cancelled
     * and ITS socket closed, each loop closes only its own socket in
     * finally and exits when superseded.
     */
    private fun startTcpAndUdpServers(identity: LocalIdentityEntity, allowClearnetDht: Boolean) {
        scope.launch {
            val (gen, oldJob, oldSocket) = listenerMutex.withLock {
                listenerGeneration++
                Triple(listenerGeneration, acceptJob, serverSocket)
            }
            oldJob?.cancel()
            runCatching { oldSocket?.close() }
            val job = scope.launch { runListenerLoop(identity, allowClearnetDht, gen) }
            listenerMutex.withLock {
                if (gen == listenerGeneration) acceptJob = job else job.cancel()
            }
        }
    }

    private suspend fun runListenerLoop(
        identity: LocalIdentityEntity, allowClearnetDht: Boolean, gen: Long
    ) {
        var backoffMs = 500L
        while (gen == listenerGeneration) {
            var ownSocket: ServerSocket? = null
            try {
                    // v1.1.9: retry the listen port before ephemeral
                    // fallback (transient holder during restart), and
                    // surface the fallback in diagnostics/telemetry.
                    var boundSocket: ServerSocket? = null
                    var bindError: Exception? = null
                    repeat(3) { attempt ->
                        if (boundSocket == null) {
                            try {
                                boundSocket = ServerSocket().apply {
                                    reuseAddress = true
                                    bind(InetSocketAddress(if (clearnetEnabled) "0.0.0.0" else "127.0.0.1", identity.listenPort))
                                }
                            } catch (e: Exception) {
                                bindError = e
                                if (attempt < 2) delay(200L * (attempt + 1))
                            }
                        }
                    }
                    val ss = boundSocket ?: run {
                        recordSendDiagnostic(
                            "TCP bind ${identity.listenPort} failed after retries " +
                                "(${bindError?.message}); ephemeral fallback"
                        )
                        ServerSocket().apply {
                            reuseAddress = true
                            bind(InetSocketAddress(if (clearnetEnabled) "0.0.0.0" else "127.0.0.1", 0))
                        }
                    }
                    ownSocket = ss
                    if (gen != listenerGeneration) { runCatching { ss.close() }; return }
                    serverSocket = ss
                    val actualPort = ss.localPort
                    val udpPort = globalTransport.start(
                        preferredPort = actualPort,
                        localNodeId = identity.nodeId,
                        allowClearnetDht = allowClearnetDht,
                        onTextFrame = { rawText, senderIp, senderPort ->
                            _telemetry.update {
                                it.copy(packetsRx = it.packetsRx + 1,
                                    lastFrameRxMs = System.currentTimeMillis())
                            }
                            if (clearnetEnabled) {
                                scope.launch {
                                    runCatching {
                                        processProtocolLine(rawText, senderIp, senderPort,
                                            replyWriter = null, viaTcp = false)
                                    }.onFailure { e ->
                                        Log.w(TAG, "UDP frame handling failed: ${e.message}")
                                        recordSendDiagnostic(
                                            "UDP frame handling failed from " +
                                                "$senderIp:$senderPort: ${e.message}"
                                        )
                                    }
                                }
                            } else {
                                recordGatedDropDiagnostic("UDP frame", senderIp, senderPort)
                            }
                        },
                        onAudioFrame = { _, _ -> /* legacy plaintext audio removed; calls use WebRTC */ }
                    )
                    val udpFallback = udpPort != actualPort
                    if (udpFallback) {
                        recordSendDiagnostic(
                            "UDP bind fallback: TCP=$actualPort UDP=$udpPort (advertising actual)"
                        )
                    }
                    _telemetry.update {
                        it.copy(isListening = true, listenPort = actualPort,
                            udpListenPort = udpPort, udpBindFallback = udpFallback,
                            acceptLoopAlive = true, localLanIp = resolveLocalIpv4())
                    }
                    // NSD only after bind, with the ACTUAL port.
                    if (lanDiscoveryEnabled && clearnetEnabled) {
                        if (nsdRegisteredPort != actualPort ||
                            nsdRegisteredNodeId != identity.nodeId
                        ) {
                            stopNsd()
                            startNsd(identity, actualPort)
                        }
                    }
                    startHeartbeatLoop()
                    backoffMs = 500L
                    while (gen == listenerGeneration && !ss.isClosed) {
                        val client = ss.accept()
                        scope.launch {
                            runCatching { handleIncomingTcpClient(client) }
                                .onFailure { e ->
                                    Log.w(TAG, "TCP client failed: ${e.message}")
                                    runCatching { client.close() }
                                }
                        }
                    }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (gen != listenerGeneration) return
                Log.w(TAG, "P2P accept loop died, rebinding: ${e.message}")
                recordSendDiagnostic("accept loop died (${e.message}); rebind in ${backoffMs}ms")
                _telemetry.update { it.copy(isListening = false, acceptLoopAlive = false) }
                delay(backoffMs)
                backoffMs = minOf(backoffMs * 2, 30_000L)
            } finally {
                // Close ONLY our own socket; never the successor's.
                ownSocket?.let { ss ->
                    runCatching { ss.close() }
                    if (serverSocket === ss) serverSocket = null
                }
            }
        }
    }

    /** Health watchdog: restart dead accept/heartbeat loops. */
    private fun startWatchdog() {
        if (watchdogJob?.isActive == true) return
        watchdogJob = scope.launch {
            while (isActive) {
                delay(15_000)
                runCatching {
                    val me = currentIdentity ?: return@runCatching
                    if (acceptJob?.isActive != true || serverSocket?.isClosed == true) {
                        recordSendDiagnostic("watchdog: accept loop dead, restarting")
                        startTcpAndUdpServers(me, allowClearnetDht = clearnetEnabled)
                    } else if (me.listenPort in 1..65535 &&
                        _telemetry.value.listenPort != me.listenPort &&
                        System.currentTimeMillis() - lastWatchdogRebindMs >=
                        watchdogRebindBackoffMs
                    ) {
                        // Listening on the wrong (ephemeral fallback)
                        // port: peers dial the advertised listen port
                        // and hit a black hole. Rebind, throttled so a
                        // genuinely occupied port is not churned.
                        lastWatchdogRebindMs = System.currentTimeMillis()
                        watchdogRebindBackoffMs =
                            NatPolicy.nextRebindBackoffMs(watchdogRebindBackoffMs)
                        recordSendDiagnostic(
                            "watchdog: listenPort=${_telemetry.value.listenPort} " +
                                "!= identity ${me.listenPort}, rebinding " +
                                "backoff=${watchdogRebindBackoffMs}ms"
                        )
                        startTcpAndUdpServers(me, allowClearnetDht = clearnetEnabled)
                    }
                    // UDP liveness (v1.1.9): a udpListenPort != listenPort
                    // mismatch ALONE never rebinds — a fallback bind is
                    // stable and rebinding churned the NAT mapping.
                    // Only a dead UDP socket rebinds, with backoff.
                    val tel = _telemetry.value
                    if (clearnetEnabled && tel.isListening &&
                        NatPolicy.watchdogShouldRebind(
                            udpAlive = globalTransport.isUdpAlive(),
                            nowMs = System.currentTimeMillis(),
                            lastRebindMs = lastWatchdogRebindMs,
                            backoffMs = watchdogRebindBackoffMs
                        )
                    ) {
                        lastWatchdogRebindMs = System.currentTimeMillis()
                        watchdogRebindBackoffMs =
                            NatPolicy.nextRebindBackoffMs(watchdogRebindBackoffMs)
                        recordSendDiagnostic(
                            "watchdog: UDP socket dead (udpPort=${tel.udpListenPort} " +
                                "listen=${tel.listenPort} fallback=${tel.udpBindFallback}), " +
                                "rebinding backoff=${watchdogRebindBackoffMs}ms"
                        )
                        startTcpAndUdpServers(me, allowClearnetDht = clearnetEnabled)
                    } else if (clearnetEnabled && tel.isListening &&
                        tel.udpBindFallback &&
                        tel.udpListenPort != tel.listenPort &&
                        System.currentTimeMillis() - lastWatchdogRebindMs >=
                        watchdogRebindBackoffMs
                    ) {
                        lastWatchdogRebindMs = System.currentTimeMillis()
                        watchdogRebindBackoffMs =
                            NatPolicy.nextRebindBackoffMs(watchdogRebindBackoffMs)
                        recordSendDiagnostic(
                            "watchdog: UDP fallback ${tel.udpListenPort} != " +
                                "${tel.listenPort}, retrying canonical bind"
                        )
                        startTcpAndUdpServers(me, allowClearnetDht = clearnetEnabled)
                    } else if (globalTransport.isUdpAlive() &&
                        tel.listenPort == me.listenPort &&
                        tel.udpListenPort == tel.listenPort
                    ) {
                        watchdogRebindBackoffMs = 45_000L
                    }
                    // NSD periodic reprobe (v1.1.8): registrations die
                    // silently and telemetry can stay stale-true; restart
                    // discovery/advertising every ~5 min regardless.
                    if (lanDiscoveryEnabled && clearnetEnabled &&
                        System.currentTimeMillis() - lastNsdRestartMs >= 300_000L
                    ) {
                        lastNsdRestartMs = System.currentTimeMillis()
                        recordSendDiagnostic("watchdog: NSD periodic reprobe restart")
                        runCatching { stopNsd(); startNsd(me, _telemetry.value.listenPort) }
                    }
                    if (heartbeatJob?.isActive != true) {
                        recordSendDiagnostic("watchdog: heartbeat dead, restarting")
                        startHeartbeatLoop()
                    }
                    if (multicastLock?.isHeld != true) acquireMulticastLock()
                    _telemetry.update {
                        it.copy(
                            acceptLoopAlive = acceptJob?.isActive == true &&
                                serverSocket?.isClosed == false,
                            heartbeatAlive = heartbeatJob?.isActive == true
                        )
                    }
                }.onFailure { Log.w(TAG, "watchdog tick failed: ${it.message}") }
            }
        }
    }

    private fun startHeartbeatLoop() {
        if (heartbeatJob?.isActive == true) return
        heartbeatJob = scope.launch {
            _telemetry.update { it.copy(heartbeatAlive = true) }
            while (isActive) {
                delay(20_000)
                // Per-tick guard: one throwing tick must never kill
                // presence (owner: heartbeat sightings stopped, peer
                // went "last seen 4 min" while app foregrounded).
                runCatching { heartbeatTick() }
                    .onFailure { Log.w(TAG, "heartbeat tick failed: ${it.message}") }
            }
        }
    }

    private fun heartbeatTick() {
        val now = System.currentTimeMillis()
        dedupCache.entries.removeIf { now - it.value > 300_000L }
        fragments.entries.removeIf {
            now - it.value.lastFragmentAt > FragPolicy.FRAG_EXPIRY_MS
        }
        completedFragIds.entries.removeIf {
            now - it.value >= FragPolicy.FRAG_TOMBSTONE_MS
        }
        tcpPool.entries.removeIf { (key, conn) ->
            val stale = !conn.isAlive() || (now - conn.lastUsedMs > 180_000L)
            if (stale) {
                conn.closeQuietly()
                lastTcpOutcome.remove(key)
            }
            stale
        }
        _telemetry.update {
            it.copy(localLanIp = resolveLocalIpv4(), activePooledLinks = tcpPool.size,
                heartbeatAlive = true)
        }
        if (!clearnetEnabled) return
        runCatching { broadcastLanAnnounce() }
        if (!presenceSharingEnabled) return
        val me = currentIdentity ?: return
        globalTransport.dhtPeers.values.forEach { peer ->
            runCatching {
                if (peer.nodeId == me.nodeId) return@runCatching
                val hello = helloFrameForPeer(peer.nodeId) ?: return@runCatching
                EndpointPolicy.orderedEndpoints(peer, null, 0, localLanIp = _telemetry.value.localLanIp).forEach { (host, port) ->
                    sendUdpMaybeFragmented(host, port, hello)
                }
            }.onFailure { Log.w(TAG, "heartbeat HELLO failed: ${it.message}") }
        }
    }

    private suspend fun handleIncomingTcpClient(socket: Socket) {
        if (!tcpConnSemaphore.tryAcquire()) {
            runCatching { socket.close() }
            recordSendDiagnostic("TCP connection refused: conn cap reached")
            return
        }
        try {
        socket.use { s ->
            runCatching {
                s.tcpNoDelay = true
                s.keepAlive = true
                s.soTimeout = 120_000
            }
            val remoteIp = s.inetAddress?.hostAddress ?: "127.0.0.1"
            val isLoopback = s.inetAddress?.isLoopbackAddress == true
            if (!clearnetEnabled && !isLoopback) {
                recordGatedDropDiagnostic("TCP connection", remoteIp, s.port)
                return
            }
            val reader = BufferedReader(InputStreamReader(s.getInputStream()), 65_536)
            val writer = PrintWriter(BufferedWriter(OutputStreamWriter(s.getOutputStream())), true)
            while (true) {
                val line = runCatching { readLineCapped(reader) }.getOrNull() ?: break
                if (line.isBlank()) continue
                _telemetry.update {
                    it.copy(packetsRx = it.packetsRx + 1,
                        lastFrameRxMs = System.currentTimeMillis())
                }
                // Concurrent per-line handling: a slow decrypt/persist
                // must not head-of-line block ACKs on this connection.
                scope.launch {
                    runCatching {
                        processProtocolLine(line, remoteIp, s.port, writer, viaTcp = true)
                    }.onFailure { e -> Log.w(TAG, "TCP frame failed: ${e.message}") }
                }
            }
        }
        } finally {
            tcpConnSemaphore.release()
        }
    }

    /** Duplicate check WITHOUT refreshing the timestamp: refreshing on
     *  retry made a lost first arrival permanently un-deliverable. */
    private fun isDuplicateNoRefresh(dedupKey: String): Boolean =
        DedupPolicy.isDuplicate(dedupCache[dedupKey], System.currentTimeMillis())

    private class VerifiedFrame(
        val type: String,
        val senderNodeId: String,
        val payload: ByteArray,
        val senderBundle: String
    )

    /** Verify outcome: frame on success; on failure a short reason
     *  for the split drop counter ("verify-failed:<reason>:<type>"). */
    private class VerifyOutcome(val frame: VerifiedFrame?, val reason: String)

    /**
     * Multi-candidate verification, in order [in-frame bundle,
     * candidate-cache bundle, known DB-row bundle]: a stale/shadow
     * bundle from one source must not veto a frame another source
     * verifies. bundleSig binds ONLY the in-frame bundle (it signs
     * that exact string); candidate/known bundles are never judged
     * against it. First candidate passing decode + nodeId binding +
     * frame signature wins.
     */
    private fun verifyFrame(parts: List<String>): VerifyOutcome {
        if (parts.size < 5 || parts[0] != "A2") {
            return VerifyOutcome(null, "malformed")
        }
        val type = parts[1]
        val senderNodeId = NodeIdPolicy.canonical(parts[2])
            ?: return VerifyOutcome(null, "bad-sender")
        val payloadB64 = parts[3]
        val sigB64 = parts[4]
        val payload = runCatching { QuantumCryptoEngine.decodeBase64(payloadB64) }
            .getOrNull() ?: return VerifyOutcome(null, "bad-payload")
        val payloadObj = runCatching {
            JSONObject(String(payload, Charsets.UTF_8))
        }.getOrNull()
        val inFrameBundle = payloadObj?.optString("bundle")
            ?.takeIf { it.isNotBlank() }
        val bundleSig = payloadObj?.optString("bundleSig")
            ?.takeIf { it.isNotBlank() }
        // Only a real bundle counts (an entry seeded from PUNCH/DHT
        // gossip carries publicKeyHex = nodeId or "" and must not
        // shadow the DB row).
        fun usable(bundle: String?): String? = bundle?.takeIf {
            it.isNotBlank() && it != senderNodeId && it.length > 16
        }
        val candidates = listOfNotNull(
            inFrameBundle,
            usable(globalTransport.dhtPeers[senderNodeId]?.publicKeyHex),
            usable(peerBundleProvider?.invoke(senderNodeId))
        ).distinct()
        if (candidates.isEmpty()) return VerifyOutcome(null, "no-bundle")
        val sig = runCatching { QuantumCryptoEngine.decodeBase64(sigB64) }
            .getOrNull() ?: return VerifyOutcome(null, "bad-sig-encoding")
        val head = "A2|$type|${parts[2]}|$payloadB64"
        // Most-specific failure wins for the counter: a candidate that
        // reached the signature check says more than one that failed
        // to decode.
        val reasonRank = mapOf(
            "bundle-decode" to 1, "nodeid-mismatch" to 2,
            "bundle-sig" to 3, "sig" to 4
        )
        var bestReason = "bundle-decode"
        for (bundle in candidates) {
            fun fail(reason: String) {
                if ((reasonRank[reason] ?: 0) > (reasonRank[bestReason] ?: 0)) {
                    bestReason = reason
                }
            }
            val keys = PeerPublicKeys.decode(bundle)
            if (keys == null) { fail("bundle-decode"); continue }
            if (IdentityCrypto.nodeIdFor(keys.ed25519Public) != senderNodeId) {
                fail("nodeid-mismatch"); continue
            }
            // bundleSig binds only the in-frame bundle string.
            if (bundle == inFrameBundle && bundleSig != null &&
                !IdentityCrypto.verifyBundleSignature(bundle, bundleSig)
            ) {
                recordSendDiagnostic(
                    "bundleSig verify failed peer=$senderNodeId type=$type"
                )
                fail("bundle-sig"); continue
            }
            if (!IdentityCrypto.verify(
                    keys.ed25519Public,
                    head.toByteArray(Charsets.UTF_8), sig
                )
            ) {
                fail("sig"); continue
            }
            return VerifyOutcome(
                VerifiedFrame(type, senderNodeId, payload, bundle), "ok"
            )
        }
        return VerifyOutcome(null, bestReason)
    }

    /** ACK key for a frame we could not verify (for typed NACK). */
    private fun nackKeyFor(type: String, payloadText: String?): String? {
        if (payloadText == null) return null
        return when (type) {
            "SECURE" -> "SEC:" + QuantumCryptoEngine.sha256Hex(
                parseSecurePayload(payloadText).envelope
            ).take(16)
            else -> runCatching {
                "CONTACT:" + JSONObject(payloadText).optString("requestId")
                    .takeIf { it.isNotBlank() }
            }.getOrNull()
        }
    }

    data class SecurePayload(val bundle: String?, val envelope: String, val listenPort: Int)

    /** SECURE payload: JSON {bundle,envelope,port} (v1.1.6) with
     *  back-compat parse of the old bare-envelope payload. */
    fun parseSecurePayload(payloadText: String): SecurePayload {
        val obj = runCatching { JSONObject(payloadText) }.getOrNull()
        val envelope = obj?.optString("envelope")?.takeIf { it.isNotBlank() }
        return if (obj != null && envelope != null) {
            SecurePayload(
                bundle = obj.optString("bundle").takeIf { it.isNotBlank() },
                envelope = envelope,
                listenPort = obj.optInt("port", 0).takeIf { it in 1..65535 } ?: 0
            )
        } else {
            SecurePayload(bundle = null, envelope = payloadText, listenPort = 0)
        }
    }

    /** Repository handler with a hard budget: timeout (or throw) is a
     *  counted false so the caller NACKs and the sender retries,
     *  instead of the ACK path hanging past every retransmit. */
    private suspend fun callHandlerWithTimeout(
        kind: String,
        block: suspend () -> Boolean
    ): Boolean {
        var completed = false
        val result = runCatching {
            withTimeoutOrNull(FeaturePolicy.HANDLER_TIMEOUT_MS) {
                try {
                    block()
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    completed = true
                    throw e
                }
            }
        }.getOrNull()
        if (result == null) {
            countAck(
                if (completed) "handler-error:$kind"
                else "handler-timeout:$kind"
            )
            recordSendDiagnostic(
                "handler ${if (completed) "error" else "timeout"} " +
                    "kind=$kind budgetMs=${FeaturePolicy.HANDLER_TIMEOUT_MS}; NACK"
            )
            return false
        }
        return result
    }

    private suspend fun processProtocolLine(
        line: String,
        remoteIp: String,
        remotePort: Int,
        replyWriter: PrintWriter?,
        viaTcp: Boolean = false
    ) {
        val reply: (String) -> Unit = { payload ->
            // ACK/NACK reply failures are delivery-critical and were
            // silent: the sender timed out with no trace on either side.
            if (replyWriter != null) {
                val ok = runCatching {
                    synchronized(replyWriter) {
                        replyWriter.println(payload)
                        replyWriter.flush()
                        !replyWriter.checkError()
                    }
                }.getOrDefault(false)
                if (!ok) {
                    recordSendDiagnostic(
                        "ACK reply failed (TCP write) to $remoteIp:$remotePort " +
                            "type=${payload.split("|").getOrNull(1) ?: "?"}"
                    )
                }
            } else if (clearnetEnabled) {
                if (!globalTransport.sendUdpText(remoteIp, remotePort, payload)) {
                    recordSendDiagnostic(
                        "ACK reply failed (UDP send) to $remoteIp:$remotePort " +
                            "type=${payload.split("|").getOrNull(1) ?: "?"}"
                    )
                }
            } else {
                recordGatedDropDiagnostic("ACK reply", remoteIp, remotePort)
            }
        }
        val parts = line.split("|")
        val rxType = when {
            parts.firstOrNull() == "A2" -> parts.getOrNull(1) ?: "A2"
            else -> parts.firstOrNull() ?: "empty"
        }
        noteRx(rxType, "$remoteIp:$remotePort", viaTcp)
        // Self-echo early drop (LAN broadcast / hairpin copies of our
        // own frames): before FRAG reassembly, before verify, before
        // ACK handling. A2 sender/responder is field 2; PUNCH family
        // carries the nodeId in field 1.
        run {
            val me = NodeIdPolicy.canonical(currentIdentity?.nodeId)
            val claimedSender = when {
                parts.firstOrNull() == "A2" ->
                    NodeIdPolicy.canonical(parts.getOrNull(2))
                parts.firstOrNull() == "PUNCH" ||
                    parts.firstOrNull() == "PUNCH_ACK" ->
                    NodeIdPolicy.canonical(parts.getOrNull(1))
                else -> null
            }
            if (me != null && claimedSender == me) {
                noteDrop("self-echo", rxType, "$remoteIp:$remotePort")
                return
            }
        }
        when (parts.firstOrNull()) {
            "PING" -> {
                reply("PONG|${currentIdentity?.nodeId ?: "node"}|${parts.getOrNull(2) ?: ""}")
                return
            }
            "PONG" -> {
                pendingAcks.complete("PING:${parts.getOrNull(2) ?: ""}")
                return
            }
            "PUNCH" -> {
                if (parts.size >= 3 && clearnetEnabled) {
                    val peerNode = NodeIdPolicy.canonical(parts[1]) ?: return
                    if (peerNode == currentIdentity?.nodeId) return
                    val peerListenPort = parts[2].toIntOrNull() ?: EndpointPolicy.LISTEN_PORT
                    val senderIsLan = EndpointPolicy.isUsableLanIp(remoteIp)
                    // TcpEndpointPolicy decides what the source pair may
                    // become (TCP ephemeral ports never become routes);
                    // PUNCH is unauthenticated, so no auth pair, ever.
                    val reg = TcpEndpointPolicy.registration(
                        remoteIp, remotePort, peerListenPort, viaTcp,
                        knownLanPort = globalTransport.dhtPeers[peerNode]?.lanPort ?: 0
                    )
                    // Advertised public pair only when the source is
                    // LAN (prefer source pair otherwise), never poison.
                    val advertisedPubIp = parts.getOrNull(3)
                        ?.takeIf { EndpointPolicy.isUsablePublicIp(it) }
                    val advertisedPubPort = parts.getOrNull(4)?.toIntOrNull()
                        ?.takeIf { it in 1..65535 && it != EndpointPolicy.LISTEN_PORT }
                        ?: 0
                    val existing = globalTransport.dhtPeers[peerNode]
                    globalTransport.registerPeerCandidate(
                        PeerEndpointCandidate(
                            nodeId = peerNode,
                            displayName = existing?.displayName ?: "Peer ${peerNode.take(6)}",
                            lanIp = reg.lanIp,
                            lanPort = reg.lanPort,
                            publicIp = reg.publicIp ?: if (senderIsLan) {
                                advertisedPubIp?.takeIf { advertisedPubPort > 0 }
                            } else {
                                null
                            },
                            publicPort = if (reg.publicIp != null) {
                                reg.publicPort
                            } else if (senderIsLan && advertisedPubIp != null) {
                                advertisedPubPort
                            } else {
                                0
                            },
                            onionAddress = existing?.onionAddress,
                            publicKeyHex = existing?.publicKeyHex ?: "",
                            verified = false,
                            // Unauthenticated hint only (H4).
                            reachable = false,
                            lastPunchAckMs = System.currentTimeMillis()
                        )
                    )
                    reply("PUNCH_ACK|${currentIdentity?.nodeId ?: ""}|${_telemetry.value.listenPort}")
                    currentIdentity?.let { me ->
                        globalTransport.punchEndpoint(remoteIp, remotePort, me.nodeId, _telemetry.value.listenPort)
                    }
                } else if (parts.size >= 3) {
                    recordGatedDropDiagnostic("PUNCH", remoteIp, remotePort)
                }
                return
            }
            "PUNCH_ACK" -> {
                if (parts.size >= 3 && clearnetEnabled) {
                    val peerNode = NodeIdPolicy.canonical(parts[1]) ?: return
                    val existing = globalTransport.dhtPeers[peerNode]
                    if (peerNode != currentIdentity?.nodeId) {
                        val peerListenPort = parts[2].toIntOrNull() ?: EndpointPolicy.LISTEN_PORT
                        val reg = TcpEndpointPolicy.registration(
                            remoteIp, remotePort, peerListenPort, viaTcp,
                            knownLanPort = existing?.lanPort ?: 0
                        )
                        globalTransport.registerPeerCandidate(
                            PeerEndpointCandidate(
                                nodeId = peerNode,
                                displayName = existing?.displayName
                                    ?: "Peer ${peerNode.take(6)}",
                                lanIp = reg.lanIp,
                                lanPort = reg.lanPort,
                                publicIp = reg.publicIp,
                                publicPort = reg.publicPort,
                                onionAddress = existing?.onionAddress,
                                publicKeyHex = existing?.publicKeyHex ?: "",
                                // PUNCH_ACK is unauthenticated: it must
                                // never claim verified identity.
                                verified = false,
                                reachable = false,
                                lastPunchAckMs = System.currentTimeMillis()
                            )
                        )
                    }
                } else if (parts.size >= 3) {
                    recordGatedDropDiagnostic("PUNCH_ACK", remoteIp, remotePort)
                }
                return
            }
        }
        if (parts.firstOrNull() == "DHT_SYNC" && clearnetEnabled) {
            // Unverified endpoint hints only (nodeId + public endpoint).
            parts.getOrNull(2)?.split(";")?.forEach { row ->
                val cols = row.split(",")
                val gossipId = NodeIdPolicy.canonical(cols.getOrNull(0))
                if (cols.size >= 4 && gossipId != null &&
                    gossipId != currentIdentity?.nodeId && cols[2].isNotBlank()
                ) {
                    // Gossip carries a public endpoint only; never file
                    // its port as a LAN port, and drop private-IP rows.
                    if (!EndpointPolicy.isUsablePublicIp(cols[2])) return@forEach
                    // Never learn the poison shape from gossip.
                    if (EndpointPolicy.isPoisonPublicPair(
                            cols[2], cols[3].toIntOrNull() ?: 0
                        )
                    ) return@forEach
                    val existing = globalTransport.dhtPeers[gossipId]
                    globalTransport.registerPeerCandidate(
                        PeerEndpointCandidate(
                            nodeId = gossipId,
                            displayName = existing?.displayName ?: "Peer ${gossipId.take(6)}",
                            lanIp = null,
                            lanPort = 0,
                            publicIp = cols[2],
                            publicPort = cols[3].toIntOrNull()?.takeIf { it in 1..65535 } ?: 0,
                            onionAddress = existing?.onionAddress,
                            publicKeyHex = existing?.publicKeyHex ?: ""
                        )
                    )
                }
            }
            return
        }
        if (parts.firstOrNull() != "A2") {
            noteDrop("non-a2", rxType, "$remoteIp:$remotePort")
            return
        }

        if (parts.getOrNull(1) == "FRAG") {
            // Fragment reassembly: sender-scoped deterministic fragId
            // (retransmit copies merge into ONE buffer), completed-id
            // tombstone, per-sender cap with oldest-incomplete
            // eviction, expiry 20s from the LAST fragment, existing
            // keys exempt from the global cap, throttled cap
            // diagnostic. Own-nodeId FRAGs already dropped as
            // self-echo above; parseFrag requires a canonical
            // 40-hex sender.
            val frag = FragPolicy.parseFrag(line) ?: run {
                noteDrop("frag-parse", rxType, "$remoteIp:$remotePort")
                return
            }
            val key = FragPolicy.bufferKey(frag.senderNodeId, frag.fragId)
            val nowFrag = System.currentTimeMillis()
            // Tombstone: retransmitted copy of a completed frame.
            val tombstonedAt = completedFragIds[key]
            if (tombstonedAt != null) {
                if (nowFrag - tombstonedAt < FragPolicy.FRAG_TOMBSTONE_MS) {
                    noteDrop("frag-tombstone", rxType, "$remoteIp:$remotePort")
                    return
                }
                completedFragIds.remove(key, tombstonedAt)
            }
            if (completedFragIds.size > 1024) {
                completedFragIds.entries.removeIf {
                    nowFrag - it.value >= FragPolicy.FRAG_TOMBSTONE_MS
                }
            }
            fragments.entries.removeIf { (k, buf) ->
                val expired =
                    nowFrag - buf.lastFragmentAt > FragPolicy.FRAG_EXPIRY_MS
                if (expired) {
                    recordSendDiagnostic(
                        "fragment expired key=$k received=${buf.received}/${buf.total}"
                    )
                }
                expired
            }
            // Admission serialized: parallel copies of one frame (or a
            // spray) must not each pass the cap check / each evict.
            val buffer = synchronized(fragments) {
                val existing = fragments[key]
                if (existing == null) {
                    val senderPrefix = key.substringBefore("|")
                    val senderKeys = fragments.keys.filter {
                        it.substringBefore("|") == senderPrefix
                    }
                    if (senderKeys.size >= FeaturePolicy.MAX_FRAG_BUFFERS_PER_SENDER) {
                        // Evict this sender's oldest incomplete buffer to
                        // make room; never drop the fresh frame while a
                        // stale partial squats on the cap.
                        val oldestKey = senderKeys.minByOrNull {
                            fragments[it]?.lastFragmentAt ?: Long.MAX_VALUE
                        }
                        val evicted = oldestKey?.let { fragments.remove(it) }
                        if (nowFrag - lastFragCapDiagMs >= 30_000L) {
                            lastFragCapDiagMs = nowFrag
                            recordSendDiagnostic(
                                "fragment per-sender cap sender=" +
                                    "${senderPrefix.take(8)} evicted oldest " +
                                    "incomplete received=" +
                                    "${evicted?.received ?: 0}/${evicted?.total ?: 0}"
                            )
                        }
                        noteDrop("frag-cap-evict", rxType, "$remoteIp:$remotePort")
                    } else if (fragments.size > 256) {
                        // Global cap applies to NEW keys only; fragments of
                        // an existing buffer are always accepted below.
                        if (nowFrag - lastFragCapDiagMs >= 30_000L) {
                            lastFragCapDiagMs = nowFrag
                            recordSendDiagnostic(
                                "fragment global cap hit sender=" +
                                    senderPrefix.take(8)
                            )
                        }
                        noteDrop("frag-cap", rxType, "$remoteIp:$remotePort")
                        return
                    }
                }
                fragments.computeIfAbsent(key) { FragmentBuffer(frag.total) }
            }
            if (buffer.total != frag.total) {
                recordSendDiagnostic("fragment total mismatch key=$key ${buffer.total}!=${frag.total}; dropped")
                noteDrop("frag-mismatch", rxType, "$remoteIp:$remotePort")
                return
            }
            var complete: String? = null
            synchronized(buffer) {
                buffer.lastFragmentAt = nowFrag
                if (buffer.parts[frag.idx] == null) {
                    buffer.parts[frag.idx] = frag.chunk
                    buffer.received++
                }
                if (buffer.received >= buffer.total && fragments.remove(key, buffer)) {
                    completedFragIds[key] = nowFrag
                    complete = buffer.parts.joinToString("") { it ?: "" }
                }
            }
            complete?.let { processProtocolLine(it, remoteIp, remotePort, replyWriter, viaTcp) }
            return
        }

        if (parts.getOrNull(1) == "ACK") {
            val ackKey = parts.getOrNull(3) ?: run {
                noteDrop("ack-malformed", rxType, "$remoteIp:$remotePort")
                return
            }
            if (!ackSignatureValid(
                    "ACK", parts.getOrNull(2), ackKey,
                    parts.getOrNull(4) ?: "", parts.getOrNull(5)
                )
            ) {
                recordSendDiagnostic("unsigned/invalid ACK dropped key=$ackKey")
                noteDrop("ack-verify", rxType, "$remoteIp:$remotePort")
                return
            }
            _telemetry.update { it.copy(lastAckMs = System.currentTimeMillis()) }
            countAck("ack-rx")
                pendingAcks.complete(ackKey)
            return
        }
        if (parts.getOrNull(1) == "NACK") {
            val ackKey = parts.getOrNull(3) ?: run {
                noteDrop("nack-malformed", rxType, "$remoteIp:$remotePort")
                return
            }
            if (!ackSignatureValid(
                    "NACK", parts.getOrNull(2), ackKey,
                    parts.getOrNull(4) ?: "", parts.getOrNull(5)
                )
            ) {
                recordSendDiagnostic("invalid NACK dropped key=$ackKey")
                noteDrop("nack-verify", rxType, "$remoteIp:$remotePort")
                return
            }
            val reason = NackReason.parse(parts.getOrNull(4))
            recordSendDiagnostic(
                "NACK received key=$ackKey reason=${reason?.name ?: "UNSPECIFIED"} " +
                    "from $remoteIp:$remotePort viaTcp=$viaTcp"
            )
            _telemetry.update { it.copy(lastNackReason = reason?.name ?: "") }
            // v1.1.9: NACK is per-endpoint, never global. The attempt
            // to this endpoint/IP aborts early; parallel LAN/public
            // attempts keep racing and may still ACK.
            // HELLO verify-fail NACKs carry ackKey HELLO:<original
            // sender> = HELLO:<me>; our lease is HELLO:<responder>.
            val effectiveAckKey = if (
                ackKey.startsWith("HELLO:") &&
                ackKey.removePrefix("HELLO:") ==
                    NodeIdPolicy.canonical(currentIdentity?.nodeId)
            ) {
                "HELLO:" + (NodeIdPolicy.canonical(parts.getOrNull(2)) ?: "")
            } else {
                ackKey
            }
            pendingAcks.noteNackFromEndpoint(
                effectiveAckKey, "$remoteIp:$remotePort", reason?.name
            )
            // Bundle re-include on NACK: UNKNOWN_SENDER / VERIFY_FAILED
            // from this responder proves it cannot verify us, i.e. it
            // does NOT hold our bundle whatever bundleKnownPeers said.
            // Forget the entry and immediately re-HELLO WITH bundle so
            // its next verify has the in-frame candidate.
            if (reason == NackReason.UNKNOWN_SENDER ||
                reason == NackReason.VERIFY_FAILED
            ) {
                val responder = NodeIdPolicy.canonical(parts.getOrNull(2))
                if (responder != null &&
                    bundleKnownPeers.remove(responder) != null
                ) {
                    recordSendDiagnostic(
                        "bundle re-include on NACK peer=${responder.take(8)} " +
                            "reason=${reason.name}"
                    )
                    helloFrameForPeer(responder, "HELLO")?.let { hello ->
                        if (replyWriter != null) reply(hello)
                        else sendUdpMaybeFragmented(remoteIp, remotePort, hello)
                    }
                } else if (responder != null) {
                    // Not marked known: next directed HELLO already
                    // includes the bundle; nothing to forget.
                    bundleKnownPeers.remove(responder)
                }
            }
            return
        }

        val verifyOutcome = verifyFrame(parts)
        val frame = verifyOutcome.frame
        if (frame == null) {
            // Counter split by reason:type so diagnostics distinguish
            // no-bundle (peer never learned us) from sig failures.
            noteDrop(
                "verify-failed:${verifyOutcome.reason}:$rxType",
                rxType, "$remoteIp:$remotePort"
            )
            // Never silent-drop: NACK with a typed reason so the sender
            // keeps the outbox row and diagnostics show the exact stage.
            val type = parts.getOrNull(1)
            if (type == "HELLO" || type == "HELLO_ACK") {
                // HELLO verify-fail: NACK UNKNOWN_SENDER (rate-limited
                // per sender+endpoint) so the sender re-includes its
                // bundle instead of heartbeating bundle-less forever
                // into a peer that cannot verify it.
                val sender = NodeIdPolicy.canonical(parts.getOrNull(2))
                if (sender != null) {
                    val rlKey = "$sender|$remoteIp"
                    val nowMs = System.currentTimeMillis()
                    val last = lastHelloNackMs[rlKey] ?: 0L
                    if (nowMs - last >= FeaturePolicy.HELLO_NACK_RATE_LIMIT_MS) {
                        lastHelloNackMs[rlKey] = nowMs
                        if (lastHelloNackMs.size > 1024) {
                            lastHelloNackMs.entries.removeIf {
                                nowMs - it.value >=
                                    FeaturePolicy.HELLO_NACK_RATE_LIMIT_MS
                            }
                        }
                        recordSendDiagnostic(
                            "HELLO verify failed peer=${sender.take(8)} " +
                                "from $remoteIp:$remotePort viaTcp=$viaTcp " +
                                "reason=${verifyOutcome.reason}; " +
                                "NACK UNKNOWN_SENDER"
                        )
                        countAck("hello-unknown-sender-nack-sent")
                        reply(
                            signedAckFrame(
                                "NACK", "HELLO:$sender",
                                NackReason.UNKNOWN_SENDER.name
                            )
                        )
                    } else {
                        countAck("hello-unknown-sender-nack-rate-limited")
                    }
                }
            } else if (type == "SECURE" || type?.startsWith("CONTACT") == true) {
                val payloadText = runCatching {
                    String(QuantumCryptoEngine.decodeBase64(parts[3]), Charsets.UTF_8)
                }.getOrNull()
                val ackKey = nackKeyFor(type, payloadText)
                val hasBundle = verifyOutcome.reason != "no-bundle"
                val reason = if (hasBundle) NackReason.VERIFY_FAILED
                    else NackReason.UNKNOWN_SENDER
                recordSendDiagnostic(
                    "verify failed type=$type from $remoteIp:$remotePort " +
                        "viaTcp=$viaTcp reason=${reason.name} " +
                        "detail=${verifyOutcome.reason}"
                )
                if (ackKey != null) {
                    reply(signedAckFrame("NACK", ackKey, reason.name))
                } else {
                    // No recoverable ackKey: counted, never silent.
                    noteDrop(
                        "verify-failed-no-ackkey:$type",
                        rxType, "$remoteIp:$remotePort"
                    )
                }
            }
            return
        }
        if (frame.senderNodeId == currentIdentity?.nodeId) {
            noteDrop("self-frame", rxType, "$remoteIp:$remotePort")
            return
        }
        val payloadText = runCatching { String(frame.payload, Charsets.UTF_8) }.getOrNull() ?: ""

        // H2 replay gate: signed ts+nonce inside the payload JSON.
        run {
            val obj = runCatching { JSONObject(payloadText) }.getOrNull()
            val ts = obj?.optLong("ts", 0L) ?: 0L
            val nonce = obj?.optString("nonce")?.takeIf { it.isNotBlank() }
            if (ts > 0 && nonce != null) {
                val nonceKey = frame.senderNodeId + "|" + nonce
                val seen = seenNonces.containsKey(nonceKey)
                if (!FeaturePolicy.replayAcceptable(
                        ts, System.currentTimeMillis(), seen
                    )
                ) {
                    // CONTACT/SECURE retries resend the same payload:
                    // a duplicate nonce inside the window is a retry,
                    // handled idempotently below; only stale ts drops.
                    if (kotlin.math.abs(System.currentTimeMillis() - ts) >
                        FeaturePolicy.REPLAY_WINDOW_MS
                    ) {
                        recordSendDiagnostic(
                            "stale frame dropped type=${frame.type} " +
                                "peer=${frame.senderNodeId.take(8)}"
                        )
                        noteDrop("stale-ts", rxType, "$remoteIp:$remotePort")
                        return
                    }
                }
                seenNonces[nonceKey] = System.currentTimeMillis()
                if (seenNonces.size > 4096) {
                    val cutoff = System.currentTimeMillis() -
                        FeaturePolicy.REPLAY_WINDOW_MS
                    seenNonces.entries.removeIf { it.value < cutoff }
                }
            }
        }

        if (frame.type == "TYPING") {
            val obj = runCatching { JSONObject(payloadText) }.getOrNull()
                ?: run {
                    noteDrop("typing-parse", rxType, "$remoteIp:$remotePort")
                    return
                }
            typingHandler?.invoke(
                frame.senderNodeId,
                obj.optString("chatId"),
                obj.optBoolean("typing", true)
            )
            return
        }

        // H9 contact flood limit per sender.
        if (frame.type.startsWith("CONTACT")) {
            val nowMs = System.currentTimeMillis()
            val deque = contactFrameTimes.computeIfAbsent(frame.senderNodeId) {
                ArrayDeque()
            }
            val floodKey = frame.senderNodeId + ":" +
                runCatching {
                    JSONObject(payloadText).optString("requestId")
                }.getOrDefault("")
            val duplicateRetry = !floodKey.endsWith(":") &&
                seenContactAckKeys.putIfAbsent(floodKey, nowMs) != null
            if (seenContactAckKeys.size > 4096) {
                seenContactAckKeys.entries.removeIf { nowMs - it.value > 300_000L }
            }
            synchronized(deque) {
                while (deque.isNotEmpty() && nowMs - deque.first() > 60_000L) {
                    deque.removeFirst()
                }
                if (!duplicateRetry &&
                    deque.size >= FeaturePolicy.MAX_CONTACT_FRAMES_PER_MIN
                ) {
                    recordSendDiagnostic(
                        "contact flood limit peer=${frame.senderNodeId.take(8)}"
                    )
                    noteDrop("contact-flood", rxType, "$remoteIp:$remotePort")
                    return
                }
                if (!duplicateRetry) deque.addLast(nowMs)
            }
        }

        when (frame.type) {
            "HELLO", "HELLO_ACK" -> {
                val obj = runCatching { JSONObject(payloadText) }.getOrNull()
                    ?: run {
                        noteDrop("hello-parse", rxType, "$remoteIp:$remotePort")
                        return
                    }
                val listenPort = obj.optInt("port", 0).takeIf { it in 1..65535 } ?: 0
                val name = obj.optString("name", "Peer ${frame.senderNodeId.take(6)}")
                val onion = obj.optString("onion", "")
                val isLan = EndpointPolicy.isUsableLanIp(remoteIp)
                // TCP source port is ephemeral: LAN pair = ip+listenPort,
                // never public/authenticated from TCP (v1.1.6 critical).
                val reg = TcpEndpointPolicy.registration(
                    remoteIp, remotePort, listenPort, viaTcp,
                    knownLanPort = globalTransport.dhtPeers[frame.senderNodeId]?.lanPort ?: 0
                )
                invalidateDhtResolution(frame.senderNodeId)
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = frame.senderNodeId,
                        displayName = name,
                        lanIp = reg.lanIp, lanPort = reg.lanPort,
                        publicIp = reg.publicIp, publicPort = reg.publicPort,
                        onionAddress = onion.takeIf { it.endsWith(".onion") },
                        publicKeyHex = frame.senderBundle,
                        verified = true,
                        reachable = true,
                        lastAuthenticatedIp = reg.lastAuthenticatedIp,
                        lastAuthenticatedPort = reg.lastAuthenticatedPort,
                        lastAuthenticatedMs = if (reg.lastAuthenticatedIp != null)
                            System.currentTimeMillis() else 0L
                    )
                )
                if (frame.type == "HELLO") {
                    // Always ACK a direct authenticated HELLO: the
                    // sender is proving a DHT/LAN endpoint before
                    // sending SECURE there. Presence sharing controls
                    // unsolicited heartbeats, not this reply.
                    helloFrameForPeer(frame.senderNodeId, "HELLO_ACK")?.let { ack ->
                        if (replyWriter != null) reply(ack)
                        else sendUdpMaybeFragmented(remoteIp, remotePort, ack)
                    }
                } else {
                    // HELLO_ACK proves the peer verified our HELLO, so
                    // it holds our bundle (until TTL / NACK says else).
                    bundleKnownPeers[frame.senderNodeId] =
                        System.currentTimeMillis()
                    pendingAcks.complete("HELLO:${frame.senderNodeId}")
                }
                _events.emit(
                    IncomingP2pEvent.PeerDiscovered(
                        nodeId = frame.senderNodeId,
                        displayName = name,
                        ipAddress = remoteIp,
                        port = remotePort,
                        publicBundle = frame.senderBundle,
                        onionAddress = onion,
                        measuredLatencyMs = 0,
                        listenPort = listenPort,
                        isLan = isLan,
                        viaTcp = viaTcp
                    )
                )
            }
            "CONTACT_REQ", "CONTACT_ACCEPT", "CONTACT_DECLINE" -> {
                val obj = runCatching { JSONObject(payloadText) }.getOrNull()
                val requestId = obj?.optString("requestId")?.takeIf { it.isNotBlank() }
                    // Malformed JSON: still try to recover the requestId
                    // so the sender gets a typed NACK instead of a
                    // silent timeout loop.
                    ?: Regex("\"requestId\"\\s*:\\s*\"([^\"]+)\"")
                        .find(payloadText)?.groupValues?.getOrNull(1)
                if (obj == null || requestId.isNullOrBlank()) {
                    noteDrop("contact-parse", rxType, "$remoteIp:$remotePort")
                    recordSendDiagnostic(
                        "CONTACT parse failed type=${frame.type} peer=${frame.senderNodeId} " +
                            "from $remoteIp:$remotePort viaTcp=$viaTcp; NACK NOT_HANDLED"
                    )
                    if (!requestId.isNullOrBlank()) {
                        reply(
                            signedAckFrame(
                                "NACK", "CONTACT:$requestId",
                                NackReason.NOT_HANDLED.name
                            )
                        )
                    }
                    return
                }
                // Recipient binding (LAN broadcast fallback): ignore
                // CONTACT frames addressed to another peer, silently
                // (no ACK/NACK — it was not for us).
                if (!ContactPolicy.addressedToMe(obj.optString("to"), currentIdentity?.nodeId)) {
                    // Broadcast frame for another peer: counted, not silent.
                    noteDrop(
                        "not-addressed-to-me", rxType, "$remoteIp:$remotePort"
                    )
                    recordSendDiagnostic(
                        "dropNotForMe type=${frame.type} " +
                            "to=${obj.optString("to").take(8)} " +
                            "me=${currentIdentity?.nodeId?.take(8)} " +
                            "from=${frame.senderNodeId.take(8)} " +
                            "src=$remoteIp:$remotePort viaTcp=$viaTcp"
                    )
                    if (obj.optString("requestId").isNotBlank() &&
                        (viaTcp || EndpointPolicy.isUsableLanIp(remoteIp))
                    ) {
                        reply(signedAckFrame(
                            "NACK",
                            "CONTACT:" + obj.optString("requestId"),
                            "NOT_FOR_ME"
                        ))
                    }
                    return
                }
                invalidateDhtResolution(frame.senderNodeId)
                // NOTE: no bundleKnownPeers add on CONTACT receipt —
                // it proves we hold THEIR bundle, not that they hold
                // ours; marking it starved their verify of our bundle.
                // NO ACK-before-process, NO dedup drop/refresh: duplicates
                // are idempotent in the repository (repost notification /
                // resend ACCEPT/DECLINE). ACK only after persist.
                val name = obj.optString("name", "Peer ${frame.senderNodeId.take(6)}")
                val listenPort = obj.optInt("port", 0).takeIf { it in 1..65535 } ?: 0
                val onion = obj.optString("onion", "")
                val isLan = EndpointPolicy.isUsableLanIp(remoteIp)
                val reg = TcpEndpointPolicy.registration(
                    remoteIp, remotePort, listenPort, viaTcp,
                    knownLanPort = globalTransport.dhtPeers[frame.senderNodeId]?.lanPort ?: 0
                )
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = frame.senderNodeId,
                        displayName = name,
                        lanIp = reg.lanIp, lanPort = reg.lanPort,
                        publicIp = reg.publicIp, publicPort = reg.publicPort,
                        onionAddress = onion.takeIf { it.endsWith(".onion") },
                        publicKeyHex = frame.senderBundle,
                        verified = true,
                        reachable = true,
                        lastAuthenticatedIp = reg.lastAuthenticatedIp,
                        lastAuthenticatedPort = reg.lastAuthenticatedPort,
                        lastAuthenticatedMs = if (reg.lastAuthenticatedIp != null)
                            System.currentTimeMillis() else 0L
                    )
                )
                val rowPort = TcpEndpointPolicy.rowPort(
                    remoteIp, remotePort, listenPort, viaTcp,
                    knownPort = globalTransport.dhtPeers[frame.senderNodeId]?.lanPort ?: 0
                )
                val event: IncomingP2pEvent = when (frame.type) {
                    "CONTACT_REQ" -> IncomingP2pEvent.ContactRequestReceived(
                        requestId, frame.senderNodeId, name, obj.optString("bio", ""),
                        remoteIp, rowPort,
                        if (isLan || viaTcp) null else remoteIp,
                        if (isLan || viaTcp) 0 else remotePort,
                        onion, frame.senderBundle, listenPort, viaTcp
                    )
                    "CONTACT_ACCEPT" -> IncomingP2pEvent.ContactRequestAccepted(
                        requestId, frame.senderNodeId, name, remoteIp, rowPort,
                        if (isLan || viaTcp) null else remoteIp,
                        if (isLan || viaTcp) 0 else remotePort,
                        onion, frame.senderBundle, listenPort, viaTcp
                    )
                    else -> IncomingP2pEvent.ContactRequestDeclined(
                        requestId, frame.senderNodeId, viaTcp
                    )
                }
                val handler = contactFrameHandler
                val persisted = if (handler != null) {
                    callHandlerWithTimeout(frame.type) { handler(event) }
                } else {
                    _events.emit(event); true
                }
                if (persisted) {
                    reply(signedAckFrame("ACK", "CONTACT:$requestId"))
                } else {
                    noteDrop(
                        "contact-not-handled", rxType, "$remoteIp:$remotePort"
                    )
                    recordSendDiagnostic(
                        "contact ${frame.type} persist failed peer=" +
                            "${frame.senderNodeId.take(8)}; NACK NOT_HANDLED"
                    )
                    reply(
                        signedAckFrame(
                            "NACK", "CONTACT:$requestId",
                            NackReason.NOT_HANDLED.name
                        )
                    )
                }
            }
            "SECURE" -> {
                // v1.1.6 payload {bundle,envelope,port}; old bare envelope
                // still parses. Bundle in-frame makes verifyFrame succeed
                // for unknown senders (pending-request path reachable).
                val securePayload = parseSecurePayload(payloadText)
                val envelope = securePayload.envelope
                val ackKey = "SEC:" + QuantumCryptoEngine.sha256Hex(envelope).take(16)
                if (isDuplicateNoRefresh(ackKey)) {
                    reply(signedAckFrame("ACK", ackKey))
                    return
                }
                val knownLanPort =
                    globalTransport.dhtPeers[frame.senderNodeId]?.lanPort ?: 0
                val reg = TcpEndpointPolicy.registration(
                    remoteIp, remotePort, securePayload.listenPort, viaTcp,
                    knownLanPort = knownLanPort
                )
                invalidateDhtResolution(frame.senderNodeId)
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = frame.senderNodeId,
                        displayName = globalTransport.dhtPeers[frame.senderNodeId]
                            ?.displayName ?: "Peer ${frame.senderNodeId.take(6)}",
                        lanIp = reg.lanIp,
                        // SECURE over TCP: keep known lanPort, never ephemeral.
                        lanPort = reg.lanPort,
                        publicIp = reg.publicIp, publicPort = reg.publicPort,
                        onionAddress = null,
                        publicKeyHex = frame.senderBundle,
                        verified = true,
                        reachable = true,
                        lastAuthenticatedIp = reg.lastAuthenticatedIp,
                        lastAuthenticatedPort = reg.lastAuthenticatedPort,
                        lastAuthenticatedMs = if (reg.lastAuthenticatedIp != null)
                            System.currentTimeMillis() else 0L
                    )
                )
                val event = IncomingP2pEvent.SecureFrameReceived(
                    frame.senderNodeId, frame.senderBundle, envelope,
                    remoteIp, remotePort, securePayload.listenPort, viaTcp
                )
                val handler = secureFrameHandler
                if (handler != null) {
                    val handled = callHandlerWithTimeout("SECURE") {
                        handler(event)
                    }
                    if (handled) {
                        dedupCache[ackKey] = System.currentTimeMillis()
                        reply(signedAckFrame("ACK", ackKey))
                    } else {
                        noteDrop(
                            "secure-not-handled", rxType, "$remoteIp:$remotePort"
                        )
                        recordSendDiagnostic(
                            "SECURE not handled from ${frame.senderNodeId.take(8)} " +
                                "$remoteIp:$remotePort viaTcp=$viaTcp; NACK DECRYPT_FAILED"
                        )
                        reply(
                            signedAckFrame(
                                "NACK", ackKey, NackReason.DECRYPT_FAILED.name
                            )
                        )
                    }
                } else {
                    dedupCache[ackKey] = System.currentTimeMillis()
                    reply(signedAckFrame("ACK", ackKey))
                    _events.emit(event)
                }
            }
            "MESH" -> {
                _events.emit(IncomingP2pEvent.MeshPacketReceived(frame.senderNodeId, frame.payload))
            }
            "SWARM_REQ" -> {
                val obj = runCatching { JSONObject(payloadText) }.getOrNull()
                    ?: run {
                        noteDrop("swarm-req-parse", rxType, "$remoteIp:$remotePort")
                        return
                    }
                val cid = obj.optString("cid")
                val index = obj.optInt("index", -1)
                if (cid.isBlank() || index < 0) {
                    noteDrop("swarm-req-invalid", rxType, "$remoteIp:$remotePort")
                    return
                }
                val pieceB64 = swarmPieceProvider?.invoke(frame.senderNodeId, cid, index)
                val respPayload = JSONObject()
                    .put("cid", cid)
                    .put("index", index)
                    .put("dataB64", pieceB64 ?: "")
                    .put("bundle", currentIdentity?.publicBundle ?: "")
                    .toString()
                signFrame("SWARM_PIECE", respPayload.toByteArray(Charsets.UTF_8))?.let { resp ->
                    if (replyWriter != null) reply(resp) else sendUdpMaybeFragmented(remoteIp, remotePort, resp)
                }
            }
            "SWARM_PIECE" -> {
                val obj = runCatching { JSONObject(payloadText) }.getOrNull()
                    ?: run {
                        noteDrop("swarm-piece-parse", rxType, "$remoteIp:$remotePort")
                        return
                    }
                val key = "${obj.optString("cid")}:${obj.optInt("index", -1)}"
                pendingSwarmPieces.remove(key)?.complete(obj.optString("dataB64").takeIf { it.isNotBlank() })
            }
            else -> {
                // No silent drops, CONTACT_* variants included.
                noteDrop(
                    "unknown-type:${frame.type}", rxType, "$remoteIp:$remotePort"
                )
                recordSendDiagnostic(
                    "unknown verified frame type=${frame.type} " +
                        "peer=${frame.senderNodeId.take(8)} dropped"
                )
            }
        }
    }

    private fun sendUdpMaybeFragmented(host: String, port: Int, frame: String): Boolean {
        if (frame.length <= MAX_UDP_FRAME_CHARS) {
            val ok = globalTransport.sendUdpText(host, port, frame)
            if (ok) _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
            return ok
        }
        val fragId = FragPolicy.fragIdFor(frame)
        val chunks = frame.chunked(FRAG_CHUNK_CHARS)
        var allOk = true
        chunks.forEachIndexed { idx, chunk ->
            val frag = FragPolicy.buildFrag(currentIdentity?.nodeId ?: "", fragId, idx, chunks.size, chunk)
            if (!globalTransport.sendUdpText(host, port, frag)) allOk = false
        }
        if (allOk) _telemetry.update { it.copy(packetsTx = it.packetsTx + chunks.size) }
        return allOk
    }

    suspend fun requestSwarmPiece(
        host: String,
        port: Int,
        cid: String,
        pieceIndex: Int,
        useTorSocks: Boolean
    ): ByteArray? {
        val key = "$cid:$pieceIndex"
        val deferred = CompletableDeferred<String?>()
        pendingSwarmPieces[key] = deferred
        val payload = JSONObject()
            .put("cid", cid)
            .put("index", pieceIndex)
            .put("bundle", currentIdentity?.publicBundle ?: "")
            .toString()
        val reqFrame = signFrame("SWARM_REQ", payload.toByteArray(Charsets.UTF_8)) ?: return null
        sendPeerFrame(host, port, reqFrame, useTorSocks)
        val b64 = withTimeoutOrNull(12_000L) { deferred.await() }
        pendingSwarmPieces.remove(key)
        return b64?.let { runCatching { QuantumCryptoEngine.decodeBase64(it) }.getOrNull() }
    }

    /**
     * Multi-path delivery as ONE race (v1.1.9). The old serial gauntlet
     * (known endpoints -> DHT lookup -> sequential DHT tries -> LAN
     * fallback) burned the whole outbox window before the LAN broadcast
     * that would have worked on the same WiFi. Now, at t=0, in parallel:
     * punch + LAN broadcast (CONTACT immediately, SECURE +400ms) +
     * re-probe + DHT lookup, with staggered per-endpoint attempts
     * (4s each), DHT endpoints joining the race (cap 4, vote-ranked),
     * one ACK lease held for the whole operation, overall deadline
     * 10s CONTACT / 12s SECURE, NACK per-endpoint (never global), and
     * return on first ACK without joining the losers.
     * Tor paranoid mode: single onion attempt, no clearnet race.
     */
    suspend fun sendToPeerBestEffort(
        peerNodeId: String?,
        primaryHost: String?,
        primaryPort: Int,
        frame: String,
        useTorSocks: Boolean,
        torParanoidMode: Boolean
    ): Int? {
        val peerNodeId = NodeIdPolicy.canonical(peerNodeId) ?: peerNodeId
        val candidate = peerNodeId?.let { globalTransport.dhtPeers[it] }
        val frameType = frame.split("|").getOrNull(1) ?: "?"

        if (torParanoidMode) {
            val onion = candidate?.onionAddress?.takeIf { it.endsWith(".onion", true) }
                ?: primaryHost?.takeIf { it.endsWith(".onion", true) }
            recordSendDiagnostic(
                "send $frameType peer=$peerNodeId route=socks-onion onion=${onion ?: "none"}"
            )
            if (onion == null) return null
            val rtt = sendPeerFrame(onion, EndpointPolicy.LISTEN_PORT, frame, true)
            if (rtt != null && !peerNodeId.isNullOrBlank()) {
                lastAckEndpointByPeer[peerNodeId] = onion to EndpointPolicy.LISTEN_PORT
            }
            return rtt
        }

        val hairpin = EndpointPolicy.hairpinEndpoints(
            candidate, primaryHost,
            myPublicIp = _telemetry.value.publicIp,
            localLanIp = _telemetry.value.localLanIp
        )
        val knownEndpoints = EndpointPolicy.orderedEndpoints(
            candidate, primaryHost, primaryPort,
            localLanIp = _telemetry.value.localLanIp
        ).let { ordered ->
            val (demoted, fresh) = ordered.partition { negativeEndpoints.isDemoted(it) }
            val base = fresh + demoted
            val lanCount = base.count { EndpointPolicy.isUsableLanIp(it.first) }
            val extra = hairpin.filter { it !in base }
            if (extra.isEmpty()) base
            else base.take(lanCount) + extra + base.drop(lanCount)
        }
        recordSendDiagnostic(
            "send $frameType peer=$peerNodeId race endpoints=" +
                knownEndpoints.joinToString(",") { "${it.first}:${it.second}" } +
                " route=${TorPolicy.routeLabel(false)} bridgeToggle=$useTorSocks " +
                _telemetry.value.natDiagnosticsLine()
        )

        val ackKey = ackKeyFor(frame)
        // One ACK lease for the whole operation: broadcast/DHT/known
        // attempts all complete the same deferred; releasing it at the
        // end can never strand a parallel attempt's ACK.
        val lease = ackKey?.let { pendingAcks.acquireLease(it) }
        val deadlineMs = RacePolicy.deadlineMs(frameType)
        val startMs = System.currentTimeMillis()
        val result = CompletableDeferred<Pair<Pair<String, Int>, Int>>()
        val tried = ConcurrentHashMap.newKeySet<Pair<String, Int>>()
        val attemptJobs = java.util.Collections.synchronizedList(mutableListOf<Job>())
        val opActive = java.util.concurrent.atomic.AtomicBoolean(true)
        val dhtDone = java.util.concurrent.atomic.AtomicBoolean(
            peerNodeId.isNullOrBlank()
        )
        val broadcastDone = java.util.concurrent.atomic.AtomicBoolean(
            peerNodeId.isNullOrBlank() || !clearnetEnabled
        )
        var secondWaveDone = false

        val outcomes = ConcurrentHashMap<Pair<String, Int>, String>()
        fun launchAttempt(
            endpoint: Pair<String, Int>,
            staggerMs: Long,
            force: Boolean = false,
            requireHelloAck: Boolean = false
        ) {
            if (!force && !tried.add(endpoint)) return
            if (force) tried.add(endpoint)
            val job = scope.launch {
                if (staggerMs > 0) delay(staggerMs)
                if (!opActive.get() || result.isCompleted) return@launch
                if (requireHelloAck && !peerNodeId.isNullOrBlank()) {
                    val hello = helloFrameForPeer(peerNodeId, "HELLO")
                    val leaseHello = pendingAcks.acquireLease("HELLO:$peerNodeId")
                    try {
                        if (hello != null) {
                            sendUdpMaybeFragmented(endpoint.first, endpoint.second, hello)
                            scope.launch {
                                sendViaPooledTcp(endpoint.first, endpoint.second, hello)
                            }
                        }
                        val ack = withTimeoutOrNull(2_500L) { leaseHello.deferred.await() }
                        if (ack == null || ack <= 0) {
                            outcomes[endpoint] = "hello-unproven"
                            recordSendDiagnostic(
                                "DHT endpoint unproven peer=$peerNodeId " +
                                    "${endpoint.first}:${endpoint.second}; SECURE withheld"
                            )
                            return@launch
                        }
                        outcomes[endpoint] = "hello-proven"
                    } finally {
                        leaseHello.release()
                    }
                }
                val rtt = withTimeoutOrNull(RacePolicy.PER_ATTEMPT_TIMEOUT_MS) {
                    sendPeerFrame(endpoint.first, endpoint.second, frame, false)
                }
                outcomes[endpoint] = when {
                    rtt != null -> "ack"
                    ackKey != null &&
                        pendingAcks.nackedFrom(ackKey, endpoint.first, endpoint.second) ->
                        "nack:${pendingAcks.nackReason(ackKey) ?: "?"}"
                    else -> "tcp:" + (lastTcpOutcome.remove(
                        "${endpoint.first}:${endpoint.second}"
                    ) ?: "no-ack")
                }
                if (rtt != null && !result.isCompleted) {
                    result.complete(endpoint to rtt)
                }
            }
            attemptJobs.add(job)
        }

        try {
            // t=0: punch every known endpoint (skip poison when an
            // alternative exists) and stagger the attempts.
            currentIdentity?.let { me ->
                val hasAlternative = knownEndpoints.any { (h, p) ->
                    !EndpointPolicy.isPoisonPublicPair(h, p)
                }
                knownEndpoints.filter { (h, p) ->
                    !hasAlternative || !EndpointPolicy.isPoisonPublicPair(h, p)
                }.forEach { (h, p) ->
                    globalTransport.punchEndpoint(
                        h, p, me.nodeId, _telemetry.value.listenPort
                    )
                }
            }
            knownEndpoints.forEachIndexed { index, endpoint ->
                launchAttempt(endpoint, index * RacePolicy.STAGGER_MS)
            }

            // t=0: re-probe (HELLO + broadcast announce + NSD heal).
            if (!peerNodeId.isNullOrBlank() && clearnetEnabled) {
                runCatching { reprobePeer(peerNodeId, primaryHost, primaryPort) }
            }

            // LAN broadcast of the signed frame: CONTACT at t=0, SECURE
            // at +400ms. Recipient binding ("to") / ratchet binding
            // makes other LAN peers ignore it.
            fun launchBroadcast(secondWave: Boolean = false) {
                if (peerNodeId.isNullOrBlank() || !clearnetEnabled || ackKey == null) {
                    broadcastDone.set(true)
                    return
                }
                scope.launch {
                    try {
                        val delayMs = if (secondWave) 0L
                        else RacePolicy.broadcastDelayMs(frameType)
                        if (delayMs > 0) delay(delayMs)
                        if (!opActive.get() || result.isCompleted) return@launch
                        val frames = if (FragPolicy.needsFragment(frame)) {
                            val fragId = FragPolicy.fragIdFor(frame)
                            val chunks = FragPolicy.chunk(frame)
                            chunks.mapIndexed { idx, chunk ->
                                FragPolicy.buildFrag(
                                    currentIdentity?.nodeId ?: "", fragId, idx,
                                    chunks.size, chunk
                                )
                            }
                        } else {
                            listOf(frame)
                        }
                        frames.forEach { fr ->
                            globalTransport.broadcastLanFrame(
                                EndpointPolicy.LISTEN_PORT, fr
                            )
                        }
                        recordSendDiagnostic(
                            "LAN broadcast race peer=$peerNodeId type=$frameType " +
                                "frames=${frames.size} delayMs=$delayMs secondWave=$secondWave"
                        )
                    } finally {
                        broadcastDone.set(true)
                    }
                }
            }
            launchBroadcast()

            // DHT lookup in parallel; endpoints join the race ranked by
            // votes, wave-capped per IP, cap 4 new attempts.
            if (!peerNodeId.isNullOrBlank()) {
                scope.launch {
                    try {
                        val nowMs = System.currentTimeMillis()
                        val cached = dhtResolutionCache[peerNodeId]
                        val cacheTtl = if (cached?.endpointsWithVotes.isNullOrEmpty()) {
                            10_000L
                        } else {
                            60_000L
                        }
                        val withVotes: List<Pair<Pair<String, Int>, Int>>
                        val cacheHit: Boolean
                        if (cached != null && nowMs - cached.atMs < cacheTtl) {
                            withVotes = cached.endpointsWithVotes
                            cacheHit = true
                        } else {
                            withVotes = globalTransport
                                .resolvePeerViaPublicDhtWithVotes(peerNodeId)
                                .mapNotNull { (addr, votes) ->
                                    addr.address?.hostAddress?.let {
                                        (it to addr.port) to votes
                                    }
                                }
                            dhtResolutionCache[peerNodeId] =
                                CachedResolution(nowMs, withVotes)
                            cacheHit = false
                        }
                        if (!opActive.get() || result.isCompleted) return@launch
                        val votes = withVotes.toMap()
                        val ranked = EndpointPolicy.rankResolvedEndpoints(
                            resolved = withVotes.map { it.first },
                            candidate = candidate,
                            votes = votes,
                            demoted = negativeEndpoints.demotedSet()
                        )
                        recordSendDiagnostic(
                            "DHT race peer=$peerNodeId type=$frameType " +
                                "resolved=${withVotes.size} cacheHit=$cacheHit trying=" +
                                ranked.take(RacePolicy.DHT_RACE_CAP)
                                    .joinToString(",") {
                                        "${it.first}:${it.second}x${votes[it] ?: 0}"
                                    }
                        )
                        val me = currentIdentity
                        ranked.filter { it !in tried }
                            .take(RacePolicy.DHT_RACE_CAP)
                            .forEachIndexed { index, endpoint ->
                                if (me != null) {
                                    globalTransport.punchEndpoint(
                                        endpoint.first, endpoint.second, me.nodeId,
                                        _telemetry.value.listenPort
                                    )
                                }
                                launchAttempt(
                                    endpoint, index * RacePolicy.STAGGER_MS,
                                    requireHelloAck = frameType == "SECURE" &&
                                        EndpointPolicy.dhtEndpointNeedsHello(endpoint, candidate)
                                )
                            }
                        // Fresh LAN candidate learned while racing (NSD /
                        // HELLO sighting): join it too.
                        val fresh = globalTransport.dhtPeers[peerNodeId]
                        EndpointPolicy.orderedEndpoints(
                            fresh, null, 0,
                            localLanIp = _telemetry.value.localLanIp
                        ).filter { EndpointPolicy.isUsableLanIp(it.first) }
                            .forEach { launchAttempt(it, 0L) }
                    } catch (e: Exception) {
                        if (e !is kotlinx.coroutines.CancellationException) {
                            recordSendDiagnostic(
                                "DHT race lookup failed peer=$peerNodeId: ${e.message}"
                            )
                        }
                    } finally {
                        dhtDone.set(true)
                    }
                }
            }

            // Wait for first ACK (attempt result or broadcast ACK on the
            // shared lease), overall deadline, or total exhaustion.
            var winner: Pair<Pair<String, Int>, Int>? = null
            while (System.currentTimeMillis() - startMs < deadlineMs) {
                if (result.isCompleted) {
                    winner = withTimeoutOrNull(1L) { result.await() }
                    break
                }
                val ack = lease?.deferred?.takeIf { it.isCompleted }
                    ?.let { withTimeoutOrNull(1L) { it.await() } }
                if (ack != null && ack > 0) {
                    // Broadcast (or an attempt whose result is racing
                    // this check) ACKed; endpoint unknown for broadcast.
                    winner = (knownEndpoints.firstOrNull()
                        ?: ("255.255.255.255" to EndpointPolicy.LISTEN_PORT)) to 1
                    break
                }
                val jobsSnapshot = synchronized(attemptJobs) { attemptJobs.toList() }
                if (dhtDone.get() && broadcastDone.get() && jobsSnapshot.isNotEmpty() &&
                    jobsSnapshot.all { it.isCompleted }
                ) {
                    val elapsed = System.currentTimeMillis() - startMs
                    val anyNack = ackKey?.let {
                        pendingAcks.nackEndpointsFor(it).isNotEmpty()
                    } ?: false
                    if (!secondWaveDone && !anyNack && elapsed < deadlineMs - 2_000L) {
                        secondWaveDone = true
                        recordSendDiagnostic(
                            "second wave peer=$peerNodeId type=$frameType elapsed=${elapsed}ms"
                        )
                        broadcastDone.set(false)
                        launchBroadcast(secondWave = true)
                        knownEndpoints.filter {
                            EndpointPolicy.isUsableLanIp(it.first) || it in hairpin
                        }.forEachIndexed { index, endpoint ->
                            launchAttempt(endpoint, index * RacePolicy.STAGGER_MS, force = true)
                        }
                        delay(250L)
                        continue
                    }
                    break
                }
                if (dhtDone.get() && broadcastDone.get() && jobsSnapshot.isEmpty() &&
                    knownEndpoints.isEmpty()
                ) {
                    break
                }
                val remaining = deadlineMs - (System.currentTimeMillis() - startMs)
                val waited = withTimeoutOrNull(minOf(250L, remaining.coerceAtLeast(1L))) {
                    result.await()
                }
                if (waited != null) {
                    winner = waited
                    break
                }
            }
            if (winner == null && result.isCompleted) {
                winner = withTimeoutOrNull(1L) { result.await() }
            }

            if (winner != null) {
                val (endpoint, rtt) = winner
                negativeEndpoints.markSucceeded(endpoint)
                if (!peerNodeId.isNullOrBlank() &&
                    endpoint.first != "255.255.255.255" &&
                    !EndpointPolicy.isPoisonPublicPair(endpoint.first, endpoint.second)
                ) {
                    lastAckEndpointByPeer[peerNodeId] = endpoint
                    val isLan = EndpointPolicy.isUsableLanIp(endpoint.first)
                    globalTransport.registerPeerCandidate(
                        PeerEndpointCandidate(
                            nodeId = peerNodeId,
                            displayName = candidate?.displayName
                                ?: "Peer ${peerNodeId.take(6)}",
                            lanIp = if (isLan) endpoint.first else null,
                            lanPort = if (isLan) EndpointPolicy.LISTEN_PORT else 0,
                            publicIp = if (isLan) null else endpoint.first,
                            publicPort = if (isLan) 0 else endpoint.second,
                            onionAddress = candidate?.onionAddress,
                            publicKeyHex = candidate?.publicKeyHex ?: "",
                            reachable = true,
                            lastPunchAckMs = System.currentTimeMillis()
                        )
                    )
                }
                recordSendDiagnostic(
                    "send $frameType ACK peer=$peerNodeId " +
                        "endpoint=${endpoint.first}:${endpoint.second} rtt=${rtt}ms " +
                        "elapsed=${System.currentTimeMillis() - startMs}ms"
                )
                return rtt
            }

            // Exhaustion: demote tried endpoints (except NACKed ones —
            // that route works, the frame was rejected) and invalidate
            // the DHT resolution cache so the next send re-resolves.
            val nacked = ackKey?.let { pendingAcks.nackEndpointsFor(it) }
                ?: emptySet()
            val toDemote = tried.filter { endpoint ->
                nacked.none { it.substringBeforeLast(":") == endpoint.first }
            }
            negativeEndpoints.markFailed(toDemote)
            if (!peerNodeId.isNullOrBlank()) invalidateDhtResolution(peerNodeId)
            val nackReason = ackKey?.let { pendingAcks.nackReason(it) }
            recordSendDiagnostic(
                "send $frameType NO_ROUTE peer=$peerNodeId " +
                    "elapsed=${System.currentTimeMillis() - startMs}ms tried=" +
                    tried.joinToString(",") {
                        "${it.first}:${it.second}[${outcomes[it] ?: "?"}]"
                    } +
                    " nacked=${nacked.joinToString(",")} " +
                    "nackReason=${nackReason ?: "none"}" +
                    if (nackReason == "NOT_FOR_ME") {
                        " IDENTITY_MISMATCH: endpoint answered but is not " +
                            "this peer identity; re-add contact via QR"
                    } else {
                        ""
                    }
            )
            return null
        } finally {
            opActive.set(false)
            // Return without joining losers: cancel them, never await.
            synchronized(attemptJobs) { attemptJobs.toList() }
                .forEach { it.cancel() }
            lease?.release()
        }
    }

    private fun ackKeyFor(frame: String): String? {
        val parts = frame.split("|")
                if (parts.firstOrNull() != "A2") return null
        return when (parts.getOrNull(1)) {
            "SECURE" -> {
                val payload = runCatching {
                    String(QuantumCryptoEngine.decodeBase64(parts[3]), Charsets.UTF_8)
                }.getOrNull() ?: return null
                "SEC:" + QuantumCryptoEngine.sha256Hex(
                    parseSecurePayload(payload).envelope
                ).take(16)
            }
            "CONTACT_REQ", "CONTACT_ACCEPT", "CONTACT_DECLINE" -> {
                val payload = runCatching {
                    JSONObject(String(QuantumCryptoEngine.decodeBase64(parts[3]), Charsets.UTF_8))
                }.getOrNull() ?: return null
                "CONTACT:" + payload.optString("requestId")
            }
            else -> null
        }
    }

    /**
     * Races UDP (fragmenting large frames) + pooled TCP; returns on first
     * transport ACK. Tor onion path: single SOCKS5 socket, replies processed
     * with the same socket writer (never clearnet).
     */
    suspend fun sendPeerFrame(
        host: String,
        port: Int,
        frame: String,
        useTorSocks: Boolean
    ): Int? {
        val socksPort = _telemetry.value.torSocksPort
        val socksHost = _telemetry.value.torSocksHost
        val isOnionHost = host.endsWith(".onion", ignoreCase = true)
        // SOCKS only for onion hosts or paranoid mode; a clearnet host
        // never goes through Tor just because the bridge toggle is on.
        // useTorSocks is accepted for call-site compatibility; routing is
        // decided by host class + paranoid (clearnetEnabled) state only.
        val shouldUseSocks = TorPolicy.shouldUseSocks(host, !clearnetEnabled, socksPort)
        if (isOnionHost && socksPort <= 0) return null
        if (!clearnetEnabled && !isOnionHost) return null

        val ackKey = ackKeyFor(frame)
        val startNs = System.nanoTime()
        fun rttMs() = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)

        if (!shouldUseSocks && !isOnionHost) {
            val lease = ackKey?.let { pendingAcks.acquireLease(it) }
            val sharedAck = lease?.deferred
            try {
                val resultRtt = coroutineScope {
                    val udpJob = async(Dispatchers.IO) {
                        // UDP copies at exactly t=0 / +700ms / +2000ms
                        // and no more: the old 400/800/1200/1400 ladder
                        // double-sent at ~1200ms (both timers fired)
                        // and kept spraying past the useful window.
                        // Deterministic fragIds make the copies merge
                        // into one receiver buffer.
                        val startMs = System.currentTimeMillis()
                        var sent = sendUdpMaybeFragmented(host, port, frame)
                        if (sharedAck == null) return@async if (sent) 1 else null
                        val deadline = startMs + 3_500L
                        for (copyAtMs in listOf(700L, 2_000L)) {
                            val waitMs = startMs + copyAtMs -
                                System.currentTimeMillis()
                            if (waitMs > 0) {
                                // Wake early on ACK or per-endpoint NACK.
                                var ack: Long? = null
                                val waitEnd = System.currentTimeMillis() + waitMs
                                while (System.currentTimeMillis() < waitEnd) {
                                    if (pendingAcks.nackedFrom(ackKey, host, port)) {
                                        return@async null
                                    }
                                    val slice = minOf(
                                        100L,
                                        waitEnd - System.currentTimeMillis()
                                    ).coerceAtLeast(1L)
                                    ack = withTimeoutOrNull(slice) {
                                        sharedAck.await()
                                    }
                                    if (ack != null) break
                                }
                                if (ack != null) {
                                    return@async if (ack > 0) rttMs() else null
                                }
                            }
                            if (pendingAcks.nackedFrom(ackKey, host, port)) {
                                return@async null
                            }
                            sent = sendUdpMaybeFragmented(host, port, frame) || sent
                        }
                        val remaining = deadline - System.currentTimeMillis()
                        if (remaining > 0) {
                            val ack = withTimeoutOrNull(remaining) {
                                sharedAck.await()
                            }
                            if (ack != null) {
                                return@async if (ack > 0) rttMs() else null
                            }
                        }
                        if (!sent) null
                        else if (sharedAck.isCompleted) {
                            val ack = withTimeoutOrNull(1L) { sharedAck.await() }
                            if (ack != null && ack > 0) rttMs() else null
                        } else null
                    }
                    val tcpJob = async(Dispatchers.IO) {
                        var sentTcp = sendViaPooledTcp(host, port, frame)
                        if (sharedAck == null) return@async if (sentTcp) rttMs() else null
                        // Poll in chunks so a per-endpoint NACK aborts
                        // this attempt early instead of waiting it out.
                        suspend fun awaitAckChunked(totalMs: Long): Long? {
                            val endMs = System.currentTimeMillis() + totalMs
                            while (System.currentTimeMillis() < endMs) {
                                if (pendingAcks.nackedFrom(ackKey, host, port)) {
                                    return -1L
                                }
                                val slice = minOf(
                                    200L, endMs - System.currentTimeMillis()
                                ).coerceAtLeast(1L)
                                val value = withTimeoutOrNull(slice) {
                                    sharedAck.await()
                                }
                                if (value != null) return value
                            }
                            return null
                        }
                        var ack = awaitAckChunked(1_800L)
                        if (ack != null) return@async if (ack > 0) rttMs() else null
                        // Fresh-TCP retry on ACK timeout in same attempt:
                        // evict only THIS pooled conn, reconnect, resend.
                        val key = "$host:$port"
                        tcpPool[key]?.let { stale -> evictPooledTcp(key, stale) }
                        sentTcp = sendViaPooledTcp(host, port, frame) || sentTcp
                        ack = awaitAckChunked(1_800L)
                        if (ack != null && ack > 0) rttMs() else null
                    }
                    select<Int?> {
                        udpJob.onAwait { res -> if (res != null) { tcpJob.cancel(); res } else tcpJob.await() }
                        tcpJob.onAwait { res -> if (res != null) { udpJob.cancel(); res } else udpJob.await() }
                    }
                }
                if (resultRtt != null) {
                    _telemetry.update { it.copy(lastRttMs = resultRtt, activePooledLinks = tcpPool.size) }
                } else if (ackKey != null) {
                    val key = "$host:$port"
                    tcpPool[key]?.let { stale -> evictPooledTcp(key, stale) }
                    recordSendDiagnostic(
                        "ACK timeout/NACK type=${frame.split("|").getOrNull(1) ?: "?"} " +
                            "$host:$port key=$ackKey " +
                            "nackReason=${pendingAcks.nackReason(ackKey) ?: "none"}; pooled TCP evicted"
                    )
                }
                return resultRtt
            } finally {
                lease?.release()
            }
        }

        val ackLease = ackKey?.let { pendingAcks.acquireLease(it) }
        val ackDeferred = ackLease?.deferred
        return try {
            val socket = Socket(Proxy(Proxy.Type.SOCKS, InetSocketAddress(socksHost, socksPort)))
            socket.use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress.createUnresolved(host, port), 20_000)
                s.soTimeout = 15_000
                val writer = PrintWriter(BufferedWriter(OutputStreamWriter(s.getOutputStream())), true)
                writer.println(frame)
                writer.flush()
                if (writer.checkError()) error("Tor socket write error")
                val reader = BufferedReader(InputStreamReader(s.getInputStream()))
                val deadline = System.currentTimeMillis() + 12_000
                while (System.currentTimeMillis() < deadline) {
                    if (ackDeferred?.isCompleted == true) break
                    val line = runCatching { readLineCapped(reader) }.getOrNull() ?: break
                    if (line.isNotBlank()) processProtocolLine(line, host, port, writer, viaTcp = true)
                    if (ackKey == null) break
                }
            }
            val ackValue = if (ackDeferred?.isCompleted == true) {
                // Completed normally (ACK > 0 or NACK -1).
                withTimeoutOrNull(1L) { ackDeferred.await() }
            } else {
                null
            }
            val acked = ackKey == null || (ackValue != null && ackValue > 0)
            if (!acked) return null
            _telemetry.update { it.copy(packetsTx = it.packetsTx + 1, lastRttMs = rttMs()) }
            rttMs()
        } catch (_: Exception) {
            null
        } finally {
            ackLease?.release()
        }
    }

    /** Evict a pooled TCP conn and clear its recorded outcome: a stale
     *  "connected" must never be reported for a later attempt. */
    private fun evictPooledTcp(key: String, conn: PooledTcpConnection) {
        if (tcpPool.remove(key, conn)) conn.closeQuietly()
        lastTcpOutcome.remove(key)
    }

    private suspend fun sendViaPooledTcp(host: String, port: Int, frame: String): Boolean {
        val key = "$host:$port"
        // Honest per-attempt outcome: clear any previous attempt's
        // result up front; this attempt sets its own below.
        lastTcpOutcome.remove(key)
        val existing = tcpPool[key]
        if (existing != null && !existing.isAlive()) {
            evictPooledTcp(key, existing)
        }
        if (existing != null && existing.isAlive()) {
            val ok = runCatching {
                existing.writeMutex.withLock {
                    existing.writer.println(frame)
                    existing.writer.flush()
                    if (existing.writer.checkError()) error("Pooled socket write error")
                    // lastUsedMs refreshes on reads only: an unacked write
                    // into a half-open socket must not keep it "fresh".
                }
                true
            }.getOrDefault(false)
            if (ok) {
                lastTcpOutcome[key] = "sent-pooled"
                _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
                return true
            }
            evictPooledTcp(key, existing)
        }
        val lock = poolConnectMutexes.getOrPut(key) { Mutex() }
        val conn = lock.withLock {
            val doubleCheck = tcpPool[key]
            if (doubleCheck != null && doubleCheck.isAlive()) return@withLock doubleCheck
            runCatching {
                val sock = Socket()
                sock.tcpNoDelay = true
                sock.keepAlive = true
                try {
                    sock.connect(InetSocketAddress(host, port), 2_200)
                } catch (e: Exception) {
                    // Refused (nothing listening / wrong port) vs
                    // timeout (black hole / NAT) point at different
                    // root causes; record which one, throttled per
                    // endpoint so retries do not flood breadcrumbs.
                    val kind = when (e) {
                        is java.net.ConnectException -> "refused"
                        is java.net.SocketTimeoutException -> "timeout"
                        else -> e.javaClass.simpleName
                    }
                    // Outcome recorded EVERY attempt (previously the
                    // diag throttle also gated it, leaving a stale
                    // "connected" from an earlier attempt); only the
                    // breadcrumb is throttled.
                    lastTcpOutcome[key] = kind
                    val nowMs = System.currentTimeMillis()
                    if (nowMs - (lastTcpConnectDiagMs[key] ?: 0L) >= 10_000L) {
                        lastTcpConnectDiagMs[key] = nowMs
                        recordSendDiagnostic(
                            "TCP connect $kind $host:$port (${e.message})"
                        )
                    }
                    runCatching { sock.close() }
                    throw e
                }
                sock.soTimeout = 120_000
                val writer = PrintWriter(BufferedWriter(OutputStreamWriter(sock.getOutputStream())), true)
                val reader = BufferedReader(InputStreamReader(sock.getInputStream()), 65_536)
                val created = PooledTcpConnection(key, sock, writer)
                tcpPool[key] = created
                _telemetry.update { it.copy(activePooledLinks = tcpPool.size) }
                lastTcpOutcome[key] = "connected-unwritten"
                scope.launch {
                    try {
                        while (isActive && created.isAlive()) {
                            val line = runCatching { readLineCapped(reader) }.getOrNull() ?: break
                            if (line.isBlank()) continue
                            created.lastUsedMs = System.currentTimeMillis()
                            _telemetry.update {
                                it.copy(packetsRx = it.packetsRx + 1,
                                    lastFrameRxMs = System.currentTimeMillis())
                            }
                            // Fast-path ACK/NACK inline; everything else
                            // concurrent so decrypt/persist never blocks
                            // the ACK reader (pendingAcks race / stall).
                            val type = line.split("|").getOrNull(1)
                            if (type == "ACK" || type == "NACK") {
                                processProtocolLine(line, host, port, writer, viaTcp = true)
                            } else {
                                launch {
                                    runCatching {
                                        processProtocolLine(line, host, port, writer, viaTcp = true)
                                    }.onFailure { e ->
                                        Log.w(TAG, "pooled TCP frame failed: ${e.message}")
                                    }
                                }
                            }
                        }
                    } finally {
                        // Death: clear outcome with the conn.
                        evictPooledTcp(key, created)
                        _telemetry.update { it.copy(activePooledLinks = tcpPool.size) }
                    }
                }
                created
            }.getOrNull()
        } ?: return false
        return runCatching {
            conn.writeMutex.withLock {
                conn.writer.println(frame)
                conn.writer.flush()
                if (conn.writer.checkError()) error("Fresh socket write error")
            }
            lastTcpOutcome[key] = "sent"
            _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
            true
        }.getOrElse {
            evictPooledTcp(key, conn)
            false
        }
    }

    private fun startNsd(identity: LocalIdentityEntity, port: Int) {
        val manager = nsdManager ?: return
        // v1.1.9: NSD always advertises the canonical listen port.
        val port = EndpointPolicy.LISTEN_PORT
        // Re-register on identity/port change: a stale registration
        // under the old nodeId/port must not shadow the current one.
        if ((registrationListener != null || discoveryListener != null) &&
            (nsdRegisteredNodeId != null && nsdRegisteredNodeId != identity.nodeId ||
                nsdRegisteredPort != 0 && nsdRegisteredPort != port)
        ) {
            recordSendDiagnostic(
                "NSD re-register: was ${nsdRegisteredNodeId?.take(8)}:$nsdRegisteredPort " +
                    "now ${identity.nodeId.take(8)}:$port"
            )
            stopNsd()
        }
        val gen = nsdGeneration
        if (registrationListener == null) {
            val serviceInfo = NsdServiceInfo().apply {
                serviceName = "Aether-${identity.nodeId.take(8)}"
                serviceType = SERVICE_TYPE
                setPort(port)
                // Full nodeId in TXT: resolve can register the candidate
                // immediately instead of waiting for a HELLO round trip.
                setAttribute("nodeId", identity.nodeId)
                setAttribute("v", "2")
            }
            val regListener = object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(info: NsdServiceInfo) {
                    if (gen != nsdGeneration) return
                    nsdRegisteredNodeId = identity.nodeId
                    nsdRegisteredPort = port
                    _telemetry.update { it.copy(nsdAdvertising = true) }
                }
                override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) {
                    if (gen != nsdGeneration) return
                    _telemetry.update { it.copy(nsdAdvertising = false) }
                    registrationListener = null
                    nsdRegisteredNodeId = null
                    nsdRegisteredPort = 0
                }
                override fun onServiceUnregistered(info: NsdServiceInfo) {
                    if (gen != nsdGeneration) return
                    _telemetry.update { it.copy(nsdAdvertising = false) }
                    registrationListener = null
                    nsdRegisteredNodeId = null
                    nsdRegisteredPort = 0
                }
                override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) {}
            }
            registrationListener = regListener
            runCatching { manager.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, regListener) }
                .onFailure { registrationListener = null }
        }
        if (discoveryListener == null) {
            val discListener = object : NsdManager.DiscoveryListener {
                override fun onDiscoveryStarted(regType: String) {
                    if (gen != nsdGeneration) return
                    _telemetry.update { it.copy(nsdDiscovering = true) }
                }
                override fun onServiceFound(service: NsdServiceInfo) {
                    if (gen != nsdGeneration) return
                    if (service.serviceType.contains("_aethermesh") &&
                        !service.serviceName.contains(identity.nodeId.take(8))
                    ) {
                        resolveDiscoveredService(manager, service)
                    }
                }
                override fun onServiceLost(service: NsdServiceInfo) {
                    if (gen != nsdGeneration) return
                    // Invalidate the stale LAN candidate for this service
                    // (name carries nodeId prefix) so sends stop trying a
                    // dead LAN pair; HELLO/DHT can re-learn it.
                    val prefix = service.serviceName.removePrefix("Aether-")
                    if (prefix.length >= 8) {
                        globalTransport.invalidateLanCandidateByPrefix(prefix)
                        recordSendDiagnostic("NSD service lost prefix=$prefix; LAN candidate invalidated")
                    }
                }
                override fun onDiscoveryStopped(serviceType: String) {
                    if (gen != nsdGeneration) return
                    _telemetry.update { it.copy(nsdDiscovering = false) }
                    discoveryListener = null
                }
                override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                    if (gen != nsdGeneration) return
                    _telemetry.update { it.copy(nsdDiscovering = false) }
                    discoveryListener = null
                }
                override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            }
            discoveryListener = discListener
            runCatching { manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discListener) }
                .onFailure { discoveryListener = null }
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveDiscoveredService(manager: NsdManager, service: NsdServiceInfo) {
        // Serialized resolves (Android NSD allows one at a time; parallel
        // resolves fail with ALREADY_ACTIVE) with retry.
        scope.launch {
            nsdResolveMutex.withLock {
                var attempt = 0
                while (attempt < 3) {
                    attempt++
                    // 3s resolve timeout: a hung resolve previously held
                    // the serialized mutex forever, blocking all NSD.
                    val resolved = withTimeoutOrNull(3_000L) {
                      kotlinx.coroutines.suspendCancellableCoroutine<NsdServiceInfo?> { cont ->
                        runCatching {
                            manager.resolveService(service, object : NsdManager.ResolveListener {
                                override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {
                                    if (cont.isActive) cont.resumeWith(Result.success(null))
                                }
                                override fun onServiceResolved(info: NsdServiceInfo) {
                                    if (cont.isActive) cont.resumeWith(Result.success(info))
                                }
                            })
                        }.onFailure { if (cont.isActive) cont.resumeWith(Result.success(null)) }
                      }
                    }
                    if (resolved != null) {
                        onNsdResolved(resolved)
                        return@withLock
                    }
                    delay(400L * attempt)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun onNsdResolved(resolved: NsdServiceInfo) {
        val host = resolved.host?.hostAddress ?: return
        if (EndpointPolicy.isLoopbackIp(host)) return
        // v1.1.9: resolve dials the canonical listen port, whatever
        // ephemeral port an older build advertised.
        val port = EndpointPolicy.LISTEN_PORT
        val nodeId = NodeIdPolicy.canonical(runCatching {
            resolved.attributes["nodeId"]?.let { String(it, Charsets.UTF_8) }
        }.getOrNull())?.takeIf { it != currentIdentity?.nodeId }
        if (nodeId != null && EndpointPolicy.isUsableLanIp(host) && port in 1..65535) {
            // Unverified LAN candidate from NSD TXT (identity proven only
            // by the authenticated HELLO that follows).
            val existing = globalTransport.dhtPeers[nodeId]
            globalTransport.registerPeerCandidate(
                PeerEndpointCandidate(
                    nodeId = nodeId,
                    displayName = existing?.displayName ?: "Peer ${nodeId.take(6)}",
                    lanIp = host, lanPort = port,
                    publicIp = null, publicPort = 0,
                    onionAddress = existing?.onionAddress,
                    publicKeyHex = existing?.publicKeyHex ?: "",
                    verified = false, reachable = false
                )
            )
        }
        // Fresh LAN candidate: flush that peer's outbox now instead of
        // waiting for the timer (contact request on same WiFi).
        if (nodeId != null) {
            recordSendDiagnostic("NSD resolved peer=$nodeId $host:$port; flushing outbox")
            runCatching { lanDiscoveryHandler?.invoke(nodeId) }
        }
        val hello = if (nodeId != null) helloFrameForPeer(nodeId) else helloFrame()
        hello ?: return
        scope.launch {
            runCatching { sendPeerFrame(host, port, hello, false) }
            sendUdpMaybeFragmented(host, port, hello)
        }
    }

    fun stopNsd() {
        nsdGeneration++
        val manager = nsdManager ?: return
        registrationListener?.let { runCatching { manager.unregisterService(it) } }
        discoveryListener?.let { runCatching { manager.stopServiceDiscovery(it) } }
        registrationListener = null
        discoveryListener = null
        nsdRegisteredNodeId = null
        nsdRegisteredPort = 0
        _telemetry.update { it.copy(nsdAdvertising = false, nsdDiscovering = false) }
    }

    fun shutdown() {
        watchdogJob?.cancel()
        heartbeatJob?.cancel()
        releaseMulticastLock()
        networkCallback?.let { cb ->
            runCatching { connectivityManager?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        stopNsd()
        acceptJob?.cancel()
        tcpPool.values.forEach { it.closeQuietly() }
        tcpPool.clear()
        lastTcpOutcome.clear()
        globalTransport.shutdown()
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    private fun resolveLocalIpv4(): String {
        // Prefer the default network's IPv4 (WiFi when on WiFi); never
        // advertise loopback.
        runCatching {
            val cm = connectivityManager
            val network = cm?.activeNetwork
            val props = network?.let { cm.getLinkProperties(it) }
            val hasVpn = cm?.getNetworkCapabilities(network)
                ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            val candidates = props?.linkAddresses
                ?.mapNotNull { it.address as? Inet4Address }
                ?.filter { !it.isLoopbackAddress && !it.isLinkLocalAddress }
                .orEmpty()
            // Prefer RFC1918 WiFi/Ethernet; skip VPN/CGNAT addresses for
            // the advertised LAN IP (QR/NSD peers cannot reach them).
            val addr = candidates.firstOrNull { EndpointPolicy.isWifiLanIp(it.hostAddress) }
                ?: if (hasVpn) null else candidates.firstOrNull {
                    !EndpointPolicy.isPrivateIp(it.hostAddress) ||
                        EndpointPolicy.isWifiLanIp(it.hostAddress)
                }
            if (addr != null) return addr.hostAddress ?: ""
        }
        return try {
            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                .filter { it.isUp && !it.isLoopback && !it.isVirtual }
                .sortedByDescending { intf ->
                    val name = intf.name.lowercase()
                    when {
                        name.startsWith("wlan") || name.startsWith("eth") -> 3
                        name.startsWith("rmnet") -> 2
                        else -> 1
                    }
                }
            for (intf in interfaces) {
                for (addr in intf.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        return addr.hostAddress ?: ""
                    }
                }
            }
            ""
        } catch (_: Exception) {
            ""
        }
    }

    companion object {
        private const val TAG = "P2pNetworkEngine"
        private const val SERVICE_TYPE = "_aethermesh._tcp."
        private const val NETWORK_REFRESH_DEBOUNCE_MS = 3_000L
        private const val SEND_DIAG_PREFS = "aether_send_diag"
        private const val SEND_DIAG_KEY = "breadcrumbs"
        private const val MAX_UDP_FRAME_CHARS = FragPolicy.MAX_UDP_FRAME_CHARS
        private const val FRAG_CHUNK_CHARS = FragPolicy.FRAG_CHUNK_CHARS
    }
}
