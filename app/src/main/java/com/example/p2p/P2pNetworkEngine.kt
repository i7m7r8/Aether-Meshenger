package com.example.p2p

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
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
    val localLanIp: String = "127.0.0.1",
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
    val statusBanner: String = "Serverless P2P initializing..."
)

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
        val ipAddress: String,
        val port: Int,
        val publicBundle: String,
        val onionAddress: String,
        val measuredLatencyMs: Int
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
        val publicBundle: String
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
        val publicBundle: String
    ) : IncomingP2pEvent

    data class ContactRequestDeclined(
        val requestId: String,
        val peerNodeId: String
    ) : IncomingP2pEvent

    data class SecureFrameReceived(
        val senderNodeId: String,
        val senderPublicBundle: String,
        val envelopeBase64: String,
        val remoteIp: String,
        val remotePort: Int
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

    private val dedupCache = ConcurrentHashMap<String, Long>()
    private val pendingAcks = ConcurrentHashMap<String, CompletableDeferred<Long>>()
    private val pendingSwarmPieces = ConcurrentHashMap<String, CompletableDeferred<String?>>()
    private val tcpPool = ConcurrentHashMap<String, PooledTcpConnection>()
    private val poolConnectMutexes = ConcurrentHashMap<String, Mutex>()
    private val fragments = ConcurrentHashMap<String, FragmentBuffer>()

    private class FragmentBuffer(val total: Int) {
        val parts = arrayOfNulls<String>(total)
        @Volatile var received = 0
        val createdAt = System.currentTimeMillis()
    }

    init {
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

    fun setIdentityMaterial(material: IdentityKeyMaterial) {
        identityMaterial = material
    }

    fun signFrame(type: String, payload: ByteArray): String? {
        val me = currentIdentity ?: return null
        val material = identityMaterial ?: return null
        val payloadB64 = QuantumCryptoEngine.encodeBase64(payload)
        val head = "A2|$type|${me.nodeId}|$payloadB64"
        val sig = IdentityCrypto.sign(material.ed25519Private, head.toByteArray(Charsets.UTF_8))
        return "$head|${QuantumCryptoEngine.encodeBase64(sig)}"
    }

    fun setPresenceSharingEnabled(enabled: Boolean) {
        presenceSharingEnabled = enabled
    }

    fun isPresenceSharingEnabled(): Boolean = presenceSharingEnabled

    fun startNode(identity: LocalIdentityEntity, enableLanDiscovery: Boolean, useTorSocks: Boolean) {
        currentIdentity = identity
        startNetworkMonitor()
        if (acceptJob == null || acceptJob?.isActive != true) {
            startTcpAndUdpServers(identity, allowClearnetDht = !useTorSocks)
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

    private fun helloFrame(type: String = "HELLO"): String? {
        val me = currentIdentity ?: return null
        val payload = JSONObject()
            .put("name", me.displayName)
            .put("port", _telemetry.value.listenPort)
            .put("bundle", me.publicBundle)
            .put("onion", me.onionAddress)
            .toString()
        return signFrame(type, payload.toByteArray(Charsets.UTF_8))
    }

    private fun broadcastLanAnnounce() {
        val frame = helloFrame() ?: return
        scope.launch {
            val port = _telemetry.value.listenPort
            globalTransport.broadcastLanFrame(42420, frame)
            if (port != 42420) globalTransport.broadcastLanFrame(port, frame)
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
            networkId = network.toString().hashCode().toLong(),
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
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                cm.registerDefaultNetworkCallback(callback)
            } else {
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build()
                cm.registerNetworkCallback(request, callback)
            }
        }.onFailure { Log.w(TAG, "Network monitor registration failed: ${it.message}") }
        // Seed the fingerprint so the first callback for the network we
        // already started on does not count as a change.
        lastFingerprint = fingerprintOf(cm.activeNetwork, cm.activeNetwork?.let { cm.getNetworkCapabilities(it) })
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
                // Debounce: handover fires several callbacks in a burst.
                val now = System.currentTimeMillis()
                if (now - lastNetworkRefreshMs < NETWORK_REFRESH_DEBOUNCE_MS) return
                lastNetworkRefreshMs = now
                scope.launch { performNetworkRefresh() }
            }
        }
    }

    private suspend fun performNetworkRefresh() {
        // Pooled TCP sockets are bound to the old route; drop them all.
        tcpPool.values.forEach { it.closeQuietly() }
        tcpPool.clear()
        _telemetry.update {
            it.copy(
                activePooledLinks = 0,
                localLanIp = resolveLocalIpv4(),
                statusBanner = "Network changed — auto-reconnecting..."
            )
        }
        globalTransport.onNetworkChanged()
        currentIdentity?.let { me ->
            if (clearnetEnabled) {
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
        val hello = helloFrame() ?: return
        val me = currentIdentity ?: return
        scope.launch {
            val candidate = globalTransport.dhtPeers[peerNodeId]
            val endpoints = linkedSetOf<Pair<String, Int>>()
            if (!host.isNullOrBlank() && port in 1..65535 && !host.endsWith(".onion", true)) {
                endpoints.add(host to port)
            }
            candidate?.publicIp?.takeIf { it.isNotBlank() && candidate.publicPort > 0 }
                ?.let { endpoints.add(it to candidate.publicPort) }
            candidate?.lanIp?.takeIf { it.isNotBlank() && candidate.lanPort > 0 }
                ?.let { endpoints.add(it to candidate.lanPort) }
            for ((h, p) in endpoints) {
                globalTransport.punchEndpoint(h, p, me.nodeId, _telemetry.value.listenPort)
                globalTransport.sendUdpText(h, p, hello)
            }
        }
    }

    fun registerKnownPeer(candidate: PeerEndpointCandidate) {
        globalTransport.registerPeerCandidate(candidate)
        currentIdentity?.let { me ->
            scope.launch { globalTransport.punchKnownPeers(me.nodeId, _telemetry.value.listenPort) }
        }
    }

    fun updateIdentity(identity: LocalIdentityEntity) {
        currentIdentity = identity
    }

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

    private fun startTcpAndUdpServers(identity: LocalIdentityEntity, allowClearnetDht: Boolean) {
        acceptJob = scope.launch {
            try {
                val ss = runCatching {
                    ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress(identity.listenPort))
                    }
                }.getOrElse {
                    ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress(0))
                    }
                }
                serverSocket = ss
                val actualPort = ss.localPort
                globalTransport.start(
                    preferredPort = actualPort,
                    localNodeId = identity.nodeId,
                    allowClearnetDht = allowClearnetDht,
                    onTextFrame = { rawText, senderIp, senderPort ->
                        _telemetry.update { it.copy(packetsRx = it.packetsRx + 1) }
                        if (clearnetEnabled) {
                            scope.launch { processProtocolLine(rawText, senderIp, senderPort, replyWriter = null) }
                        }
                    },
                    onAudioFrame = { _, _ -> /* legacy plaintext audio removed; calls use WebRTC */ }
                )
                _telemetry.update {
                    it.copy(isListening = true, listenPort = actualPort, localLanIp = resolveLocalIpv4())
                }
                startHeartbeatLoop()
                while (isActive && !ss.isClosed) {
                    val client = ss.accept()
                    launch { handleIncomingTcpClient(client) }
                }
            } catch (e: Exception) {
                Log.w(TAG, "P2P server stopped: ${e.message}")
                _telemetry.update { it.copy(isListening = false) }
            }
        }
    }

    private fun startHeartbeatLoop() {
        heartbeatJob?.cancel()
        heartbeatJob = scope.launch {
            while (isActive) {
                delay(20_000)
                val now = System.currentTimeMillis()
                dedupCache.entries.removeIf { now - it.value > 300_000L }
                fragments.entries.removeIf { now - it.value.createdAt > 60_000L }
                tcpPool.entries.removeIf { (_, conn) ->
                    val stale = !conn.isAlive() || (now - conn.lastUsedMs > 180_000L)
                    if (stale) conn.closeQuietly()
                    stale
                }
                _telemetry.update {
                    it.copy(localLanIp = resolveLocalIpv4(), activePooledLinks = tcpPool.size)
                }
                if (!clearnetEnabled || !presenceSharingEnabled) continue
                val me = currentIdentity ?: continue
                val hello = helloFrame() ?: continue
                globalTransport.dhtPeers.values.forEach { peer ->
                    if (peer.nodeId == me.nodeId) return@forEach
                    val host = peer.publicIp ?: peer.lanIp
                    val port = if (peer.publicIp != null && peer.publicPort > 0) peer.publicPort else peer.lanPort
                    if (!host.isNullOrBlank() && !host.endsWith(".onion", true)) {
                        globalTransport.sendUdpText(host, port, hello)
                    }
                }
            }
        }
    }

    private suspend fun handleIncomingTcpClient(socket: Socket) {
        socket.use { s ->
            runCatching {
                s.tcpNoDelay = true
                s.keepAlive = true
                s.soTimeout = 120_000
            }
            val remoteIp = s.inetAddress?.hostAddress ?: "127.0.0.1"
            val isLoopback = s.inetAddress?.isLoopbackAddress == true
            if (!clearnetEnabled && !isLoopback) return
            val reader = BufferedReader(InputStreamReader(s.getInputStream()), 65_536)
            val writer = PrintWriter(BufferedWriter(OutputStreamWriter(s.getOutputStream())), true)
            while (true) {
                val line = runCatching { reader.readLine() }.getOrNull() ?: break
                if (line.isBlank()) continue
                _telemetry.update { it.copy(packetsRx = it.packetsRx + 1) }
                processProtocolLine(line, remoteIp, s.port, writer)
            }
        }
    }

    private fun markSeenIfDuplicate(dedupKey: String): Boolean {
        val now = System.currentTimeMillis()
        val prev = dedupCache.putIfAbsent(dedupKey, now)
        if (prev != null && now - prev < 300_000L) return true
        if (prev != null) dedupCache[dedupKey] = now
        return false
    }

    private class VerifiedFrame(
        val type: String,
        val senderNodeId: String,
        val payload: ByteArray,
        val senderBundle: String
    )

    private fun verifyFrame(parts: List<String>): VerifiedFrame? {
        if (parts.size < 5 || parts[0] != "A2") return null
        val type = parts[1]
        val senderNodeId = parts[2]
        val payloadB64 = parts[3]
        val sigB64 = parts[4]
        val payload = runCatching { QuantumCryptoEngine.decodeBase64(payloadB64) }.getOrNull() ?: return null
        val bundle = runCatching {
            JSONObject(String(payload, Charsets.UTF_8)).optString("bundle").takeIf { it.isNotBlank() }
        }.getOrNull() ?: globalTransport.dhtPeers[senderNodeId]?.publicKeyHex?.takeIf { it.isNotBlank() }
        ?: return null
        val keys = PeerPublicKeys.decode(bundle) ?: return null
        if (IdentityCrypto.nodeIdFor(keys.ed25519Public) != senderNodeId) return null
        val head = "A2|$type|$senderNodeId|$payloadB64"
        val sig = runCatching { QuantumCryptoEngine.decodeBase64(sigB64) }.getOrNull() ?: return null
        if (!IdentityCrypto.verify(keys.ed25519Public, head.toByteArray(Charsets.UTF_8), sig)) return null
        return VerifiedFrame(type, senderNodeId, payload, bundle)
    }

    private suspend fun processProtocolLine(
        line: String,
        remoteIp: String,
        remotePort: Int,
        replyWriter: PrintWriter?
    ) {
        val reply: (String) -> Unit = { payload ->
            if (replyWriter != null) {
                synchronized(replyWriter) {
                    replyWriter.println(payload)
                    replyWriter.flush()
                }
            } else if (clearnetEnabled) {
                globalTransport.sendUdpText(remoteIp, remotePort, payload)
            }
        }
        val parts = line.split("|")
        when (parts.firstOrNull()) {
            "PING" -> {
                reply("PONG|${currentIdentity?.nodeId ?: "node"}|${parts.getOrNull(2) ?: ""}")
                return
            }
            "PONG" -> {
                pendingAcks.remove("PING:${parts.getOrNull(2) ?: ""}")?.complete(System.currentTimeMillis())
                return
            }
            "PUNCH" -> {
                if (parts.size >= 3 && clearnetEnabled) {
                    val peerNode = parts[1]
                    if (peerNode == currentIdentity?.nodeId) return
                    val peerPort = parts[2].toIntOrNull() ?: remotePort
                    val advertisedPubIp = parts.getOrNull(3)?.takeIf { it.isNotBlank() } ?: remoteIp
                    val advertisedPubPort = parts.getOrNull(4)?.toIntOrNull()?.takeIf { it > 0 } ?: remotePort
                    val existing = globalTransport.dhtPeers[peerNode]
                    globalTransport.registerPeerCandidate(
                        PeerEndpointCandidate(
                            nodeId = peerNode,
                            displayName = existing?.displayName ?: "Peer ${peerNode.take(6)}",
                            lanIp = remoteIp,
                            lanPort = peerPort,
                            publicIp = advertisedPubIp,
                            publicPort = advertisedPubPort,
                            onionAddress = existing?.onionAddress,
                            publicKeyHex = existing?.publicKeyHex ?: ""
                        )
                    )
                    reply("PUNCH_ACK|${currentIdentity?.nodeId ?: ""}|${_telemetry.value.listenPort}")
                    currentIdentity?.let { me ->
                        globalTransport.punchEndpoint(remoteIp, remotePort, me.nodeId, _telemetry.value.listenPort)
                    }
                }
                return
            }
            "PUNCH_ACK" -> {
                if (parts.size >= 3 && clearnetEnabled) {
                    val peerNode = parts[1]
                    val existing = globalTransport.dhtPeers[peerNode]
                    if (existing != null && peerNode != currentIdentity?.nodeId) {
                        globalTransport.registerPeerCandidate(
                            existing.copy(publicIp = remoteIp, publicPort = remotePort)
                        )
                    }
                }
                return
            }
        }
        if (parts.firstOrNull() == "DHT_SYNC" && clearnetEnabled) {
            // Unverified endpoint hints only (nodeId + public endpoint).
            parts.getOrNull(2)?.split(";")?.forEach { row ->
                val cols = row.split(",")
                if (cols.size >= 4 && cols[0].isNotBlank() &&
                    cols[0] != currentIdentity?.nodeId && cols[2].isNotBlank()
                ) {
                    val existing = globalTransport.dhtPeers[cols[0]]
                    globalTransport.registerPeerCandidate(
                        PeerEndpointCandidate(
                            nodeId = cols[0],
                            displayName = existing?.displayName ?: "Peer ${cols[0].take(6)}",
                            lanIp = existing?.lanIp,
                            lanPort = existing?.lanPort ?: (cols[3].toIntOrNull() ?: 42420),
                            publicIp = cols[2],
                            publicPort = cols[3].toIntOrNull() ?: 42420,
                            onionAddress = existing?.onionAddress,
                            publicKeyHex = existing?.publicKeyHex ?: ""
                        )
                    )
                }
            }
            return
        }
        if (parts.firstOrNull() != "A2") return

        if (parts.getOrNull(1) == "FRAG") {
            if (parts.size < 7) return
            val fragId = parts[3]
            val idx = parts[4].toIntOrNull() ?: return
            val total = parts[5].toIntOrNull() ?: return
            if (total <= 0 || total > 512 || idx !in 0 until total) return
            val buffer = fragments.getOrPut(fragId) { FragmentBuffer(total) }
            synchronized(buffer) {
                if (buffer.parts[idx] == null) {
                    buffer.parts[idx] = parts[6]
                    buffer.received++
                }
            }
            if (buffer.received >= total) {
                fragments.remove(fragId)
                processProtocolLine(buffer.parts.joinToString("") { it ?: "" }, remoteIp, remotePort, replyWriter)
            }
            return
        }

        if (parts.getOrNull(1) == "ACK") {
            val ackKey = parts.getOrNull(3) ?: return
            pendingAcks.remove(ackKey)?.complete(System.currentTimeMillis())
            return
        }

        val frame = verifyFrame(parts) ?: return
        if (frame.senderNodeId == currentIdentity?.nodeId) return
        val payloadText = runCatching { String(frame.payload, Charsets.UTF_8) }.getOrNull() ?: ""

        when (frame.type) {
            "HELLO", "HELLO_ACK" -> {
                val obj = runCatching { JSONObject(payloadText) }.getOrNull() ?: return
                val port = obj.optInt("port", remotePort)
                val name = obj.optString("name", "Peer ${frame.senderNodeId.take(6)}")
                val onion = obj.optString("onion", "")
                val isLan = isPrivateIp(remoteIp)
                val existing = globalTransport.dhtPeers[frame.senderNodeId]
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = frame.senderNodeId,
                        displayName = name,
                        lanIp = if (isLan) remoteIp else existing?.lanIp,
                        lanPort = port,
                        publicIp = if (isLan) existing?.publicIp else remoteIp,
                        publicPort = if (isLan) (existing?.publicPort ?: 0) else remotePort,
                        onionAddress = onion.takeIf { it.endsWith(".onion") },
                        publicKeyHex = frame.senderBundle
                    )
                )
                if (frame.type == "HELLO") {
                    // Presence privacy: when sharing is off, never answer
                    // presence heartbeats.
                    if (presenceSharingEnabled) {
                        helloFrame("HELLO_ACK")?.let { reply(it) }
                    }
                } else {
                    pendingAcks.remove("HELLO:${frame.senderNodeId}")?.complete(System.currentTimeMillis())
                }
                // Every authenticated HELLO is a presence sighting and must
                // reach the repository to refresh last-seen — the old 5-min
                // dedup here silently froze presence. The repository
                // decides what else (outbox retry) a sighting triggers.
                _events.emit(
                    IncomingP2pEvent.PeerDiscovered(
                        nodeId = frame.senderNodeId,
                        displayName = name,
                        ipAddress = remoteIp,
                        port = port,
                        publicBundle = frame.senderBundle,
                        onionAddress = onion,
                        measuredLatencyMs = 0
                    )
                )
            }
            "CONTACT_REQ", "CONTACT_ACCEPT", "CONTACT_DECLINE" -> {
                val obj = runCatching { JSONObject(payloadText) }.getOrNull() ?: return
                val requestId = obj.optString("requestId")
                if (requestId.isBlank()) return
                reply("A2|ACK|${currentIdentity?.nodeId ?: ""}|CONTACT:$requestId|")
                if (markSeenIfDuplicate("${frame.type}:$requestId")) return
                val name = obj.optString("name", "Peer ${frame.senderNodeId.take(6)}")
                val port = obj.optInt("port", remotePort)
                val onion = obj.optString("onion", "")
                val isLan = isPrivateIp(remoteIp)
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = frame.senderNodeId,
                        displayName = name,
                        lanIp = if (isLan) remoteIp else null,
                        lanPort = port,
                        publicIp = if (isLan) null else remoteIp,
                        publicPort = if (isLan) 0 else remotePort,
                        onionAddress = onion.takeIf { it.endsWith(".onion") },
                        publicKeyHex = frame.senderBundle
                    )
                )
                when (frame.type) {
                    "CONTACT_REQ" -> _events.emit(
                        IncomingP2pEvent.ContactRequestReceived(
                            requestId, frame.senderNodeId, name, obj.optString("bio", ""),
                            remoteIp, port,
                            if (isLan) null else remoteIp, if (isLan) 0 else remotePort,
                            onion, frame.senderBundle
                        )
                    )
                    "CONTACT_ACCEPT" -> _events.emit(
                        IncomingP2pEvent.ContactRequestAccepted(
                            requestId, frame.senderNodeId, name, remoteIp, port,
                            if (isLan) null else remoteIp, if (isLan) 0 else remotePort,
                            onion, frame.senderBundle
                        )
                    )
                    else -> _events.emit(
                        IncomingP2pEvent.ContactRequestDeclined(requestId, frame.senderNodeId)
                    )
                }
            }
            "SECURE" -> {
                val envelope = payloadText
                val ackKey = "SEC:" + QuantumCryptoEngine.sha256Hex(envelope).take(16)
                reply("A2|ACK|${currentIdentity?.nodeId ?: ""}|$ackKey|")
                if (markSeenIfDuplicate(ackKey)) return
                _events.emit(
                    IncomingP2pEvent.SecureFrameReceived(
                        frame.senderNodeId, frame.senderBundle, envelope, remoteIp, remotePort
                    )
                )
            }
            "MESH" -> {
                _events.emit(IncomingP2pEvent.MeshPacketReceived(frame.senderNodeId, frame.payload))
            }
            "SWARM_REQ" -> {
                val obj = runCatching { JSONObject(payloadText) }.getOrNull() ?: return
                val cid = obj.optString("cid")
                val index = obj.optInt("index", -1)
                if (cid.isBlank() || index < 0) return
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
                val obj = runCatching { JSONObject(payloadText) }.getOrNull() ?: return
                val key = "${obj.optString("cid")}:${obj.optInt("index", -1)}"
                pendingSwarmPieces.remove(key)?.complete(obj.optString("dataB64").takeIf { it.isNotBlank() })
            }
        }
    }

    private fun isPrivateIp(ip: String): Boolean =
        ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("127.") ||
            (ip.startsWith("172.") && (ip.split(".").getOrNull(1)?.toIntOrNull() ?: 0) in 16..31)

    private fun sendUdpMaybeFragmented(host: String, port: Int, frame: String): Boolean {
        if (frame.length <= MAX_UDP_FRAME_CHARS) {
            val ok = globalTransport.sendUdpText(host, port, frame)
            if (ok) _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
            return ok
        }
        val fragId = UUID.randomUUID().toString().take(12)
        val chunks = frame.chunked(FRAG_CHUNK_CHARS)
        var allOk = true
        chunks.forEachIndexed { idx, chunk ->
            val frag = "A2|FRAG|${currentIdentity?.nodeId ?: ""}|$fragId|$idx|${chunks.size}|$chunk"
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
     * Multi-path delivery with public Mainline DHT fallback: known endpoints
     * first (UDP+TCP race), then DHT lookup of the peer's newest announced
     * endpoint, punch, deliver. Tor onion endpoint in paranoid mode.
     * Returns RTT ms on transport ACK, null if unreachable (caller queues in
     * the outbox and retries when the peer reappears via DHT/LAN).
     */
    suspend fun sendToPeerBestEffort(
        peerNodeId: String?,
        primaryHost: String?,
        primaryPort: Int,
        frame: String,
        useTorSocks: Boolean,
        torParanoidMode: Boolean
    ): Int? {
        val candidate = peerNodeId?.let { globalTransport.dhtPeers[it] }
        val endpoints = linkedSetOf<Pair<String, Int>>()
        if (torParanoidMode) {
            val onion = candidate?.onionAddress?.takeIf { it.endsWith(".onion", true) }
                ?: primaryHost?.takeIf { it.endsWith(".onion", true) }
            if (onion != null) endpoints.add(onion to 42420)
        } else {
            if (!primaryHost.isNullOrBlank() && primaryPort in 1..65535 &&
                !primaryHost.endsWith(".onion", true)
            ) {
                endpoints.add(primaryHost to primaryPort)
            }
            if (candidate != null) {
                candidate.lanIp?.takeIf { it.isNotBlank() && candidate.lanPort > 0 }?.let {
                    endpoints.add(it to candidate.lanPort)
                }
                candidate.publicIp?.takeIf { it.isNotBlank() && candidate.publicPort > 0 }?.let {
                    endpoints.add(it to candidate.publicPort)
                }
            }
        }
        if (endpoints.isNotEmpty()) {
            val fastResult = if (!useTorSocks && !torParanoidMode && endpoints.size > 1) {
                coroutineScope {
                    val jobs = endpoints.map { (h, p) ->
                        async { sendPeerFrame(h, p, frame, useTorSocks = false) }
                    }
                    var best: Int? = null
                    for (j in jobs) {
                        val r = j.await()
                        if (r != null) { best = r; break }
                    }
                    jobs.forEach { it.cancel() }
                    best
                }
            } else {
                var firstOk: Int? = null
                for ((h, p) in endpoints) {
                    val r = sendPeerFrame(h, p, frame, useTorSocks || torParanoidMode)
                    if (r != null) { firstOk = r; break }
                }
                firstOk
            }
            if (fastResult != null) return fastResult
        }
        if (!torParanoidMode && !useTorSocks && !peerNodeId.isNullOrBlank()) {
            val resolved = globalTransport.resolvePeerViaPublicDht(peerNodeId)
            val me = currentIdentity
            val myPort = _telemetry.value.listenPort
            for (sockAddr in resolved.take(4)) {
                val ip = sockAddr.address?.hostAddress ?: continue
                val p = sockAddr.port
                if (me != null) globalTransport.punchEndpoint(ip, p, me.nodeId, myPort)
                delay(150)
                val rtt = sendPeerFrame(ip, p, frame, useTorSocks = false)
                if (rtt != null) {
                    globalTransport.registerPeerCandidate(
                        PeerEndpointCandidate(
                            nodeId = peerNodeId,
                            displayName = candidate?.displayName ?: "Peer ${peerNodeId.take(6)}",
                            lanIp = candidate?.lanIp,
                            lanPort = candidate?.lanPort ?: p,
                            publicIp = ip,
                            publicPort = p,
                            onionAddress = candidate?.onionAddress,
                            publicKeyHex = candidate?.publicKeyHex ?: ""
                        )
                    )
                    return rtt
                }
            }
        }
        return null
    }

    private fun ackKeyFor(frame: String): String? {
        val parts = frame.split("|")
                if (parts.firstOrNull() != "A2") return null
        return when (parts.getOrNull(1)) {
            "SECURE" -> {
                val payload = runCatching {
                    String(QuantumCryptoEngine.decodeBase64(parts[3]), Charsets.UTF_8)
                }.getOrNull() ?: return null
                "SEC:" + QuantumCryptoEngine.sha256Hex(payload).take(16)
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
        val shouldUseSocks = (useTorSocks || isOnionHost) && socksPort > 0
        if (isOnionHost && socksPort <= 0) return null
        if (!clearnetEnabled && !isOnionHost) return null

        val ackKey = ackKeyFor(frame)
        val startNs = System.nanoTime()
        fun rttMs() = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)

        if (!shouldUseSocks && !isOnionHost) {
            val sharedAck = ackKey?.let { key ->
                CompletableDeferred<Long>().also { pendingAcks[key] = it }
            }
            val resultRtt = coroutineScope {
                val udpJob = async(Dispatchers.IO) {
                    val sent = sendUdpMaybeFragmented(host, port, frame)
                    if (!sent) return@async null
                    if (sharedAck != null) {
                        if (withTimeoutOrNull(2_500L) { sharedAck.await() } != null) rttMs() else null
                    } else 1
                }
                val tcpJob = async(Dispatchers.IO) {
                    val sentTcp = sendViaPooledTcp(host, port, frame)
                    if (!sentTcp) return@async null
                    if (sharedAck != null) {
                        if (withTimeoutOrNull(3_500L) { sharedAck.await() } != null) rttMs() else null
                    } else rttMs()
                }
                select<Int?> {
                    udpJob.onAwait { res -> if (res != null) { tcpJob.cancel(); res } else tcpJob.await() }
                    tcpJob.onAwait { res -> if (res != null) { udpJob.cancel(); res } else udpJob.await() }
                }
            }
            ackKey?.let { pendingAcks.remove(it) }
            if (resultRtt != null) {
                _telemetry.update { it.copy(lastRttMs = resultRtt, activePooledLinks = tcpPool.size) }
            }
            return resultRtt
        }

        val ackDeferred = ackKey?.let { key ->
            CompletableDeferred<Long>().also { pendingAcks[key] = it }
        }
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
                    val line = runCatching { reader.readLine() }.getOrNull() ?: break
                    if (line.isNotBlank()) processProtocolLine(line, host, port, writer)
                    if (ackKey == null) break
                }
            }
            val acked = ackKey == null || ackDeferred?.isCompleted == true
            ackKey?.let { pendingAcks.remove(it) }
            if (!acked) return null
            _telemetry.update { it.copy(packetsTx = it.packetsTx + 1, lastRttMs = rttMs()) }
            rttMs()
        } catch (_: Exception) {
            ackKey?.let { pendingAcks.remove(it) }
            null
        }
    }

    private suspend fun sendViaPooledTcp(host: String, port: Int, frame: String): Boolean {
        val key = "$host:$port"
        val existing = tcpPool[key]
        if (existing != null && existing.isAlive()) {
            val ok = runCatching {
                existing.writeMutex.withLock {
                    existing.writer.println(frame)
                    existing.writer.flush()
                    if (existing.writer.checkError()) error("Pooled socket write error")
                    existing.lastUsedMs = System.currentTimeMillis()
                }
                true
            }.getOrDefault(false)
            if (ok) {
                _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
                return true
            }
            tcpPool.remove(key)
            existing.closeQuietly()
        }
        val lock = poolConnectMutexes.getOrPut(key) { Mutex() }
        val conn = lock.withLock {
            val doubleCheck = tcpPool[key]
            if (doubleCheck != null && doubleCheck.isAlive()) return@withLock doubleCheck
            runCatching {
                val sock = Socket()
                sock.tcpNoDelay = true
                sock.keepAlive = true
                sock.connect(InetSocketAddress(host, port), 2_200)
                sock.soTimeout = 120_000
                val writer = PrintWriter(BufferedWriter(OutputStreamWriter(sock.getOutputStream())), true)
                val reader = BufferedReader(InputStreamReader(sock.getInputStream()), 65_536)
                val created = PooledTcpConnection(key, sock, writer)
                tcpPool[key] = created
                _telemetry.update { it.copy(activePooledLinks = tcpPool.size) }
                scope.launch {
                    try {
                        while (isActive && created.isAlive()) {
                            val line = runCatching { reader.readLine() }.getOrNull() ?: break
                            if (line.isBlank()) continue
                            created.lastUsedMs = System.currentTimeMillis()
                            _telemetry.update { it.copy(packetsRx = it.packetsRx + 1) }
                            processProtocolLine(line, host, port, writer)
                        }
                    } finally {
                        tcpPool.remove(key, created)
                        created.closeQuietly()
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
                conn.lastUsedMs = System.currentTimeMillis()
            }
            _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
            true
        }.getOrElse {
            tcpPool.remove(key, conn)
            conn.closeQuietly()
            false
        }
    }

    private fun startNsd(identity: LocalIdentityEntity, port: Int) {
        val manager = nsdManager ?: return
        if (registrationListener == null) {
            val serviceInfo = NsdServiceInfo().apply {
                serviceName = "Aether-${identity.nodeId.take(8)}"
                serviceType = SERVICE_TYPE
                setPort(port)
            }
            val regListener = object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(info: NsdServiceInfo) {
                    _telemetry.update { it.copy(nsdAdvertising = true) }
                }
                override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) {
                    _telemetry.update { it.copy(nsdAdvertising = false) }
                }
                override fun onServiceUnregistered(info: NsdServiceInfo) {
                    _telemetry.update { it.copy(nsdAdvertising = false) }
                }
                override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) {}
            }
            registrationListener = regListener
            runCatching { manager.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, regListener) }
        }
        if (discoveryListener == null) {
            val discListener = object : NsdManager.DiscoveryListener {
                override fun onDiscoveryStarted(regType: String) {
                    _telemetry.update { it.copy(nsdDiscovering = true) }
                }
                override fun onServiceFound(service: NsdServiceInfo) {
                    if (service.serviceType.contains("_aethermesh") &&
                        !service.serviceName.contains(identity.nodeId.take(8))
                    ) {
                        resolveDiscoveredService(manager, service)
                    }
                }
                override fun onServiceLost(service: NsdServiceInfo) {}
                override fun onDiscoveryStopped(serviceType: String) {
                    _telemetry.update { it.copy(nsdDiscovering = false) }
                }
                override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                    _telemetry.update { it.copy(nsdDiscovering = false) }
                }
                override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            }
            discoveryListener = discListener
            runCatching { manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discListener) }
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveDiscoveredService(manager: NsdManager, service: NsdServiceInfo) {
        runCatching {
            manager.resolveService(service, object : NsdManager.ResolveListener {
                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
                override fun onServiceResolved(resolved: NsdServiceInfo) {
                    val host = resolved.host?.hostAddress ?: return
                    val port = resolved.port
                    val hello = helloFrame() ?: return
                    scope.launch { sendPeerFrame(host, port, hello, false) }
                }
            })
        }
    }

    fun stopNsd() {
        val manager = nsdManager ?: return
        registrationListener?.let { runCatching { manager.unregisterService(it) } }
        discoveryListener?.let { runCatching { manager.stopServiceDiscovery(it) } }
        registrationListener = null
        discoveryListener = null
        _telemetry.update { it.copy(nsdAdvertising = false, nsdDiscovering = false) }
    }

    fun shutdown() {
        heartbeatJob?.cancel()
        networkCallback?.let { cb ->
            runCatching { connectivityManager?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        stopNsd()
        acceptJob?.cancel()
        tcpPool.values.forEach { it.closeQuietly() }
        tcpPool.clear()
        globalTransport.shutdown()
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    private fun resolveLocalIpv4(): String {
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
                        return addr.hostAddress ?: "127.0.0.1"
                    }
                }
            }
            "127.0.0.1"
        } catch (_: Exception) {
            "127.0.0.1"
        }
    }

    companion object {
        private const val TAG = "P2pNetworkEngine"
        private const val SERVICE_TYPE = "_aethermesh._tcp."
        private const val NETWORK_REFRESH_DEBOUNCE_MS = 3_000L
        private const val MAX_UDP_FRAME_CHARS = 40_000
        private const val FRAG_CHUNK_CHARS = 24_000
    }
}
