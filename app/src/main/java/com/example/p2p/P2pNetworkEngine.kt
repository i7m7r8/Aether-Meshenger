package com.example.p2p

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.util.Log
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.LocalIdentityEntity
import kotlinx.coroutines.CompletableDeferred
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
    val statusBanner: String = "Standalone Global P2P Initializing..."
)

sealed interface IncomingP2pEvent {
    data class PeerDiscovered(
        val nodeId: String,
        val displayName: String,
        val ipAddress: String,
        val port: Int,
        val publicKeyHex: String,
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
        val publicKeyHex: String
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
        val publicKeyHex: String
    ) : IncomingP2pEvent

    data class ContactRequestDeclined(
        val requestId: String,
        val peerNodeId: String
    ) : IncomingP2pEvent

    data class MessageReceived(
        val chatId: String,
        val senderNodeId: String,
        val senderName: String,
        val senderPublicKeyHex: String,
        val messageId: String,
        val plaintextContent: String,
        val blockHash: String,
        val timestamp: Long
    ) : IncomingP2pEvent

    data class MediaMessageReceived(
        val chatId: String,
        val senderNodeId: String,
        val senderName: String,
        val senderPublicKeyHex: String,
        val messageId: String,
        val mediaType: String,
        val fileName: String,
        val caption: String,
        val cid: String?,
        val totalSizeBytes: Long,
        val voiceDurationSec: Int,
        val mediaBytes: ByteArray?,
        val blockHash: String,
        val timestamp: Long
    ) : IncomingP2pEvent

    data class CallSignalReceived(
        val peerNodeId: String,
        val peerName: String,
        val isVideo: Boolean,
        val action: String
    ) : IncomingP2pEvent

    data class MeshPacketReceived(
        val senderNodeId: String,
        val payloadBytes: ByteArray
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
    fun closeQuietly() {
        runCatching { socket.close() }
    }
}

class P2pNetworkEngine(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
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

    private val _events = MutableSharedFlow<IncomingP2pEvent>(extraBufferCapacity = 128)
    val events: SharedFlow<IncomingP2pEvent> = _events.asSharedFlow()

    private var currentIdentity: LocalIdentityEntity? = null
    private var swarmPieceProvider: (suspend (cid: String, pieceIndex: Int) -> String?)? = null
    private var audioFrameListener: ((senderNodeId: String, pcmBytes: ByteArray) -> Unit)? = null

    private val dedupCache = ConcurrentHashMap<String, Long>()
    private val pendingAcks = ConcurrentHashMap<String, CompletableDeferred<Long>>()
    private val pendingSwarmPieces = ConcurrentHashMap<String, CompletableDeferred<String?>>()
    private val tcpPool = ConcurrentHashMap<String, PooledTcpConnection>()
    private val poolConnectMutexes = ConcurrentHashMap<String, Mutex>()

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

    fun setSwarmPieceProvider(provider: suspend (cid: String, pieceIndex: Int) -> String?) {
        swarmPieceProvider = provider
    }

    fun setAudioFrameListener(listener: ((senderNodeId: String, pcmBytes: ByteArray) -> Unit)?) {
        audioFrameListener = listener
    }

    fun startNode(identity: LocalIdentityEntity, enableLanDiscovery: Boolean, useTorSocks: Boolean) {
        currentIdentity = identity
        if (acceptJob == null || acceptJob?.isActive != true) {
            startTcpAndUdpServers(identity, allowClearnetDht = enableLanDiscovery && !useTorSocks)
        }
        val lanIp = resolveLocalIpv4()
        _telemetry.update {
            it.copy(
                localLanIp = lanIp,
                statusBanner = if (useTorSocks && it.torSocksPort > 0) {
                    "Tor SOCKS5 :${it.torSocksPort} Active"
                } else if (it.publicIp != null) {
                    "Global P2P + BEP-5 DHT Online (${it.publicIp}:${it.publicPort})"
                } else {
                    "Serverless P2P Listening on $lanIp:${it.listenPort}"
                }
            )
        }

        if (enableLanDiscovery) {
            startNsd(identity, _telemetry.value.listenPort)
            broadcastLanAnnounce(identity)
        } else {
            stopNsd()
        }
    }

    private fun broadcastLanAnnounce(identity: LocalIdentityEntity) {
        scope.launch {
            val port = _telemetry.value.listenPort
            val announce = "HELLO|${identity.nodeId}|${identity.displayName}|$port|${identity.publicKeyHex}|${identity.onionAddress}"
            globalTransport.broadcastLanFrame(42420, announce)
            if (port != 42420) {
                globalTransport.broadcastLanFrame(port, announce)
            }
        }
    }

    fun refreshGlobalNat() {
        val port = _telemetry.value.listenPort
        scope.launch {
            globalTransport.refreshNatDiscovery(port, currentIdentity?.nodeId)
            currentIdentity?.let {
                globalTransport.punchKnownPeers(it.nodeId, port)
                broadcastLanAnnounce(it)
            }
        }
    }

    fun registerKnownPeer(candidate: PeerEndpointCandidate) {
        globalTransport.registerPeerCandidate(candidate)
        currentIdentity?.let { me ->
            scope.launch {
                globalTransport.punchKnownPeers(me.nodeId, _telemetry.value.listenPort)
            }
        }
    }

    fun sendVoiceAudioFrame(host: String, port: Int, pcmBytes: ByteArray) {
        val nodeId = currentIdentity?.nodeId ?: return
        if (globalTransport.sendUdpAudioFrame(host, port, nodeId, pcmBytes)) {
            _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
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
        globalTransport.setClearnetEnabled(
            enabled = !torParanoid,
            localNodeId = currentIdentity?.nodeId,
            listenPort = _telemetry.value.listenPort
        )
        if (torParanoid) {
            stopNsd()
            // Close clearnet TCP pool sockets when switching to Paranoid Tor Onion-only mode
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
                    torParanoid && activeSocks && torBootstrapped -> "Ultra-Paranoid Tor SOCKS5 :$socksPort Ready"
                    torParanoid && activeSocks -> "Bootstrapping Optional Tor Circuit..."
                    torParanoid -> "Ultra-Paranoid Mode (Clearnet DHT/NSD Locked)"
                    nat.publicIp != null -> "Global P2P + BEP-5 DHT (${nat.publicIp}:${nat.publicPort})"
                    else -> "Serverless P2P Mesh (${it.localLanIp}:${it.listenPort})"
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
                        processProtocolLine(rawText, senderIp, senderPort, replyWriter = null)
                    },
                    onAudioFrame = { senderNodeId, pcmBytes ->
                        audioFrameListener?.invoke(senderNodeId, pcmBytes)
                    }
                )

                _telemetry.update {
                    it.copy(
                        isListening = true,
                        listenPort = actualPort,
                        localLanIp = resolveLocalIpv4()
                    )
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
                dedupCache.entries.removeIf { now - it.value > 120_000L }
                tcpPool.entries.removeIf { (_, conn) ->
                    val stale = !conn.isAlive() || (now - conn.lastUsedMs > 180_000L)
                    if (stale) conn.closeQuietly()
                    stale
                }
                _telemetry.update {
                    it.copy(
                        localLanIp = resolveLocalIpv4(),
                        activePooledLinks = tcpPool.size
                    )
                }
                val me = currentIdentity ?: continue
                val hello = "HELLO|${me.nodeId}|${me.displayName}|${_telemetry.value.listenPort}|${me.publicKeyHex}|${me.onionAddress}"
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
            val reader = BufferedReader(InputStreamReader(s.getInputStream()), 65_536)
            val writer = PrintWriter(BufferedWriter(OutputStreamWriter(s.getOutputStream())), true)
            val remoteIp = s.inetAddress?.hostAddress ?: "127.0.0.1"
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
        if (prev != null && now - prev < 60_000L) {
            return true
        }
        if (prev != null) dedupCache[dedupKey] = now
        return false
    }

    private suspend fun processProtocolLine(
        line: String,
        remoteIp: String,
        remotePort: Int,
        replyWriter: PrintWriter?
    ) {
        val parts = line.split("|")
        val reply: (String) -> Unit = { payload ->
            if (replyWriter != null) {
                synchronized(replyWriter) {
                    replyWriter.println(payload)
                    replyWriter.flush()
                }
            } else {
                globalTransport.sendUdpText(remoteIp, remotePort, payload)
            }
        }

        when (parts.firstOrNull()) {
            "PING" -> {
                val nonce = parts.getOrNull(2) ?: ""
                reply("PONG|${currentIdentity?.nodeId ?: "node"}|$nonce")
            }
            "PONG" -> {
                val nonce = parts.getOrNull(2) ?: ""
                pendingAcks.remove("PING:$nonce")?.complete(System.currentTimeMillis())
            }
            "PUNCH" -> if (parts.size >= 3) {
                val peerNode = parts[1]
                if (peerNode == currentIdentity?.nodeId) return
                val peerPort = parts[2].toIntOrNull() ?: remotePort
                val advertisedPubIp = parts.getOrNull(3)?.takeIf { it.isNotBlank() } ?: remoteIp
                val advertisedPubPort = parts.getOrNull(4)?.toIntOrNull()?.takeIf { it > 0 } ?: remotePort
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = peerNode,
                        displayName = "Mesh Node ${peerNode.take(6)}",
                        lanIp = remoteIp,
                        lanPort = peerPort,
                        publicIp = advertisedPubIp,
                        publicPort = advertisedPubPort,
                        onionAddress = null,
                        publicKeyHex = peerNode
                    )
                )
                reply("PUNCH_ACK|${currentIdentity?.nodeId ?: ""}|${_telemetry.value.listenPort}")
            }
            "DHT_SYNC" -> if (parts.size >= 3) {
                val entries = parts[2].split(";").filter { it.isNotBlank() }
                entries.forEach { row ->
                    val cols = row.split(",")
                    if (cols.size >= 5 && cols[0] != currentIdentity?.nodeId) {
                        globalTransport.registerPeerCandidate(
                            PeerEndpointCandidate(
                                nodeId = cols[0],
                                displayName = cols[1],
                                lanIp = null,
                                lanPort = cols[3].toIntOrNull() ?: 42420,
                                publicIp = cols[2],
                                publicPort = cols[3].toIntOrNull() ?: 42420,
                                onionAddress = null,
                                publicKeyHex = cols[4]
                            )
                        )
                    }
                }
            }
            "HELLO" -> if (parts.size >= 6) {
                val nodeId = parts[1]
                if (nodeId == currentIdentity?.nodeId) return
                val port = parts[3].toIntOrNull() ?: 42420
                val pubKey = parts[4]
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = nodeId,
                        displayName = parts[2],
                        lanIp = remoteIp,
                        lanPort = port,
                        publicIp = remoteIp,
                        publicPort = port,
                        onionAddress = parts[5],
                        publicKeyHex = pubKey
                    )
                )
                val me = currentIdentity
                reply("HELLO_ACK|${me?.nodeId ?: ""}|${me?.displayName ?: "Node"}|${me?.publicKeyHex ?: ""}|${me?.onionAddress ?: ""}|$remotePort")
                if (!markSeenIfDuplicate("HELLO:$nodeId:$remoteIp:$pubKey")) {
                    _events.emit(
                        IncomingP2pEvent.PeerDiscovered(
                            nodeId = nodeId,
                            displayName = parts[2],
                            ipAddress = remoteIp,
                            port = port,
                            publicKeyHex = pubKey,
                            onionAddress = parts[5],
                            measuredLatencyMs = 8
                        )
                    )
                }
            }
            "HELLO_ACK" -> if (parts.size >= 4) {
                val nodeId = parts[1]
                if (nodeId.isNotBlank() && nodeId != currentIdentity?.nodeId) {
                    val pubKey = parts[3]
                    val onion = parts.getOrNull(4)?.takeIf { it.isNotBlank() } ?: "${nodeId.take(16)}.onion"
                    val listenP = parts.getOrNull(5)?.toIntOrNull() ?: remotePort
                    globalTransport.registerPeerCandidate(
                        PeerEndpointCandidate(
                            nodeId = nodeId,
                            displayName = parts[2],
                            lanIp = remoteIp,
                            lanPort = listenP,
                            publicIp = remoteIp,
                            publicPort = listenP,
                            onionAddress = onion,
                            publicKeyHex = pubKey
                        )
                    )
                    pendingAcks.remove("HELLO:$nodeId")?.complete(System.currentTimeMillis())
                    _events.emit(
                        IncomingP2pEvent.PeerDiscovered(
                            nodeId = nodeId,
                            displayName = parts[2],
                            ipAddress = remoteIp,
                            port = listenP,
                            publicKeyHex = pubKey,
                            onionAddress = onion,
                            measuredLatencyMs = 4
                        )
                    )
                }
            }
            "CONTACT_REQ" -> if (parts.size >= 10) {
                // CONTACT_REQ|reqId|senderNodeId|displayName|bio|listenPort|publicIp|publicPort|onionAddress|publicKeyHex
                val reqId = parts[1]
                reply("CONTACT_ACK|$reqId")
                if (markSeenIfDuplicate("CREQ:$reqId")) return
                val senderNodeId = parts[2]
                if (senderNodeId == currentIdentity?.nodeId) return
                val listenP = parts[5].toIntOrNull() ?: remotePort
                val pubIp = parts[6].takeIf { it.isNotBlank() } ?: remoteIp
                val pubP = parts[7].toIntOrNull()?.takeIf { it > 0 } ?: listenP
                val onion = parts[8].ifBlank { "${senderNodeId.take(16).lowercase()}.onion" }
                val pubKey = parts[9]
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = senderNodeId,
                        displayName = parts[3],
                        lanIp = remoteIp,
                        lanPort = listenP,
                        publicIp = pubIp,
                        publicPort = pubP,
                        onionAddress = onion,
                        publicKeyHex = pubKey
                    )
                )
                _events.emit(
                    IncomingP2pEvent.ContactRequestReceived(
                        requestId = reqId,
                        senderNodeId = senderNodeId,
                        displayName = parts[3],
                        bio = parts[4],
                        ipAddress = remoteIp,
                        port = listenP,
                        publicIp = pubIp,
                        publicPort = pubP,
                        onionAddress = onion,
                        publicKeyHex = pubKey
                    )
                )
            }
            "CONTACT_ACCEPT" -> if (parts.size >= 9) {
                // CONTACT_ACCEPT|reqId|senderNodeId|displayName|listenPort|publicIp|publicPort|onionAddress|publicKeyHex
                val reqId = parts[1]
                reply("CONTACT_ACK|$reqId")
                if (markSeenIfDuplicate("CACC:$reqId")) return
                val senderNodeId = parts[2]
                val listenP = parts[4].toIntOrNull() ?: remotePort
                val pubIp = parts[5].takeIf { it.isNotBlank() } ?: remoteIp
                val pubP = parts[6].toIntOrNull()?.takeIf { it > 0 } ?: listenP
                val onion = parts[7].ifBlank { "${senderNodeId.take(16).lowercase()}.onion" }
                val pubKey = parts[8]
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = senderNodeId,
                        displayName = parts[3],
                        lanIp = remoteIp,
                        lanPort = listenP,
                        publicIp = pubIp,
                        publicPort = pubP,
                        onionAddress = onion,
                        publicKeyHex = pubKey
                    )
                )
                _events.emit(
                    IncomingP2pEvent.ContactRequestAccepted(
                        requestId = reqId,
                        peerNodeId = senderNodeId,
                        displayName = parts[3],
                        ipAddress = remoteIp,
                        port = listenP,
                        publicIp = pubIp,
                        publicPort = pubP,
                        onionAddress = onion,
                        publicKeyHex = pubKey
                    )
                )
            }
            "CONTACT_DECLINE" -> if (parts.size >= 3) {
                val reqId = parts[1]
                reply("CONTACT_ACK|$reqId")
                if (markSeenIfDuplicate("CDEC:$reqId")) return
                _events.emit(IncomingP2pEvent.ContactRequestDeclined(reqId, parts[2]))
            }
            "CONTACT_ACK" -> {
                val reqId = parts.getOrNull(1) ?: ""
                pendingAcks.remove("CONTACT:$reqId")?.complete(System.currentTimeMillis())
            }
            "ENCMSG" -> if (parts.size >= 9) {
                val msgId = parts[5]
                reply("MSG_ACK|$msgId")
                if (markSeenIfDuplicate("MSG:$msgId")) return
                val senderNodeId = parts[2]
                val senderPubKey = parts[3]
                val cipherText = parts[6]
                val peerKeyHint = parts.getOrNull(9)
                val decryptedText = decryptWithFallback(cipherText, senderPubKey, peerKeyHint)
                    ?: "[Encrypted message - syncing key with ${parts[4]}]"
                _events.emit(
                    IncomingP2pEvent.MessageReceived(
                        chatId = parts[1],
                        senderNodeId = senderNodeId,
                        senderName = parts[4],
                        senderPublicKeyHex = senderPubKey,
                        messageId = msgId,
                        plaintextContent = decryptedText,
                        blockHash = parts[7],
                        timestamp = parts[8].toLongOrNull() ?: System.currentTimeMillis()
                    )
                )
            }
            "ENCMEDIA" -> if (parts.size >= 7) {
                val msgId = parts[1]
                reply("MSG_ACK|$msgId")
                if (markSeenIfDuplicate("MEDIA:$msgId")) return
                val senderNodeId = parts[3]
                val senderPubKey = parts[4]
                val senderName = parts[5]
                val envelopeB64 = parts[6]
                val blockHash = parts.getOrNull(7) ?: ""
                val ts = parts.getOrNull(8)?.toLongOrNull() ?: System.currentTimeMillis()
                val peerKeyHint = parts.getOrNull(9)
                val jsonStr = decryptWithFallback(envelopeB64, senderPubKey, peerKeyHint) ?: return
                runCatching {
                    val obj = JSONObject(jsonStr)
                    val inlineB64 = obj.optString("dataB64").takeIf { it.isNotBlank() }
                    val mediaBytes = inlineB64?.let { QuantumCryptoEngine.decodeBase64(it) }
                    _events.emit(
                        IncomingP2pEvent.MediaMessageReceived(
                            chatId = parts[2],
                            senderNodeId = senderNodeId,
                            senderName = senderName,
                            senderPublicKeyHex = senderPubKey,
                            messageId = msgId,
                            mediaType = obj.optString("mediaType", "FILE"),
                            fileName = obj.optString("fileName", "media.bin"),
                            caption = obj.optString("caption", ""),
                            cid = obj.optString("cid").takeIf { it.isNotBlank() },
                            totalSizeBytes = obj.optLong("totalSize", mediaBytes?.size?.toLong() ?: 0L),
                            voiceDurationSec = obj.optInt("voiceSec", 0),
                            mediaBytes = mediaBytes,
                            blockHash = blockHash,
                            timestamp = ts
                        )
                    )
                }
            }
            "MSG_ACK" -> {
                val msgId = parts.getOrNull(1) ?: ""
                pendingAcks.remove("MSG:$msgId")?.complete(System.currentTimeMillis())
            }
            "CALL" -> if (parts.size >= 5) {
                val peerNodeId = parts[1]
                val action = parts[4]
                val seq = parts.getOrNull(5) ?: ""
                reply("CALL_ACK|$peerNodeId|$action|$seq")
                if (markSeenIfDuplicate("CALL:$peerNodeId:$action:$seq")) return
                _events.emit(
                    IncomingP2pEvent.CallSignalReceived(
                        peerNodeId = peerNodeId,
                        peerName = parts[2],
                        isVideo = parts[3] == "VIDEO",
                        action = action
                    )
                )
            }
            "CALL_ACK" -> {
                val seq = parts.getOrNull(3) ?: ""
                pendingAcks.remove("CALL:$seq")?.complete(System.currentTimeMillis())
            }
            "SWARM_PIECE_REQ" -> if (parts.size >= 3) {
                val cid = parts[1]
                val pieceIdx = parts[2].toIntOrNull() ?: -1
                val encodedPiece = swarmPieceProvider?.invoke(cid, pieceIdx)
                if (encodedPiece != null) {
                    reply("SWARM_PIECE|$cid|$pieceIdx|$encodedPiece")
                } else {
                    reply("SWARM_MISSING|$cid|$pieceIdx")
                }
            }
            "SWARM_PIECE" -> if (parts.size >= 4) {
                val key = "${parts[1]}:${parts[2]}"
                pendingSwarmPieces.remove(key)?.complete(parts[3])
            }
            "SWARM_MISSING" -> if (parts.size >= 3) {
                val key = "${parts[1]}:${parts[2]}"
                pendingSwarmPieces.remove(key)?.complete(null)
            }
            "MESH_PKT" -> if (parts.size >= 3) {
                val senderNodeId = parts[1]
                val raw = QuantumCryptoEngine.decodeBase64(parts[2])
                _events.emit(IncomingP2pEvent.MeshPacketReceived(senderNodeId, raw))
            }
        }
    }

    private fun decryptWithFallback(
        ciphertextBase64: String,
        senderPubKey: String,
        peerKeyHint: String?
    ): String? {
        val me = currentIdentity ?: return null
        val candidates = listOfNotNull(
            me.publicKeyHex,
            me.nodeId,
            peerKeyHint?.takeIf { it.isNotBlank() }
        ).distinct()
        for (localCandidate in candidates) {
            val res = runCatching {
                val (sessionKey, _) = QuantumCryptoEngine.deriveHybridSessionKey(localCandidate, senderPubKey)
                String(QuantumCryptoEngine.decryptAesGcm(ciphertextBase64, sessionKey), Charsets.UTF_8)
            }.getOrNull()
            if (res != null) return res
        }
        return null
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
        val reqFrame = "SWARM_PIECE_REQ|$cid|$pieceIndex"
        sendPeerFrame(host, port, reqFrame, useTorSocks)
        val b64 = withTimeoutOrNull(8_000L) { deferred.await() }
        pendingSwarmPieces.remove(key)
        return b64?.let { QuantumCryptoEngine.decodeBase64(it) }
    }

    /**
     * Multi-path delivery with BitTorrent Mainline BEP-5 DHT fallback:
     * 1. Sends immediately to primary/alternate known endpoints using parallel UDP+Pooled TCP race (~1-5ms).
     * 2. If all direct endpoints time out and clearnet is allowed, queries Mainline BEP-5 DHT for
     *    `peerNodeId`'s newest public `ip:port`, punches NAT, and delivers!
     */
    suspend fun sendToPeerBestEffort(
        peerNodeId: String?,
        primaryHost: String?,
        primaryPort: Int,
        frame: String,
        useTorSocks: Boolean,
        torParanoidMode: Boolean
    ): Int? {
        val dhtCandidate = peerNodeId?.let { globalTransport.dhtPeers[it] }
        val endpoints = linkedSetOf<Pair<String, Int>>()

        if (!primaryHost.isNullOrBlank() && primaryPort in 1..65535) {
            endpoints.add(primaryHost to primaryPort)
        }
        if (!torParanoidMode && dhtCandidate != null) {
            dhtCandidate.lanIp?.takeIf { it.isNotBlank() && dhtCandidate.lanPort > 0 }?.let {
                endpoints.add(it to dhtCandidate.lanPort)
            }
            dhtCandidate.publicIp?.takeIf { it.isNotBlank() && dhtCandidate.publicPort > 0 }?.let {
                endpoints.add(it to dhtCandidate.publicPort)
            }
        }
        if (torParanoidMode && dhtCandidate?.onionAddress?.endsWith(".onion", true) == true) {
            endpoints.add(dhtCandidate.onionAddress to 42420)
        }

        if (endpoints.isNotEmpty()) {
            // Try all known clearnet endpoints in parallel so roving LAN<->WAN switches instantaneously
            val fastResult = if (!useTorSocks && endpoints.size > 1) {
                coroutineScope {
                    val jobs = endpoints.map { (h, p) ->
                        async { sendPeerFrame(h, p, frame, useTorSocks = false) }
                    }
                    var best: Int? = null
                    for (j in jobs) {
                        val r = j.await()
                        if (r != null) {
                            best = r
                            break
                        }
                    }
                    best
                }
            } else {
                var firstOk: Int? = null
                for ((h, p) in endpoints) {
                    val r = sendPeerFrame(h, p, frame, useTorSocks)
                    if (r != null) {
                        firstOk = r
                        break
                    }
                }
                firstOk
            }
            if (fastResult != null) return fastResult
        }

        // Serverless Public BitTorrent BEP-5 DHT fallback resolution when peer IP changed!
        if (!torParanoidMode && !useTorSocks && !peerNodeId.isNullOrBlank()) {
            val resolved = globalTransport.resolvePeerViaPublicDht(peerNodeId)
            val me = currentIdentity
            val myPort = _telemetry.value.listenPort
            for (sockAddr in resolved.take(4)) {
                val ip = sockAddr.address?.hostAddress ?: continue
                val p = sockAddr.port
                if (me != null) {
                    globalTransport.punchEndpoint(ip, p, me.nodeId, myPort)
                }
                val rtt = sendPeerFrame(ip, p, frame, useTorSocks = false)
                if (rtt != null) {
                    globalTransport.registerPeerCandidate(
                        PeerEndpointCandidate(
                            nodeId = peerNodeId,
                            displayName = dhtCandidate?.displayName ?: "Peer ${peerNodeId.take(6)}",
                            lanIp = dhtCandidate?.lanIp,
                            lanPort = dhtCandidate?.lanPort ?: p,
                            publicIp = ip,
                            publicPort = p,
                            onionAddress = dhtCandidate?.onionAddress,
                            publicKeyHex = dhtCandidate?.publicKeyHex ?: peerNodeId
                        )
                    )
                    return rtt
                }
            }
        }
        return null
    }

    /**
     * Near-0ms Frame Delivery:
     * Races UDP datagram + Persistent Keep-Alive TCP (`tcpNoDelay = true`) simultaneously and returns
     * immediately on whichever ACK arrives first (avoiding blocking UDP timeouts before trying TCP!).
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

        val parts = frame.split("|")
        val ackKey = when (parts.firstOrNull()) {
            "ENCMSG" -> "MSG:${parts.getOrNull(5) ?: ""}"
            "ENCMEDIA" -> "MSG:${parts.getOrNull(1) ?: ""}"
            "CALL" -> "CALL:${parts.getOrNull(5) ?: ""}"
            "HELLO" -> "HELLO:${parts.getOrNull(1) ?: ""}"
            "PING" -> "PING:${parts.getOrNull(2) ?: ""}"
            "CONTACT_REQ", "CONTACT_ACCEPT", "CONTACT_DECLINE" -> "CONTACT:${parts.getOrNull(1) ?: ""}"
            else -> null
        }

        val startNs = System.nanoTime()

        if (!shouldUseSocks && !isOnionHost) {
            val sharedAck = ackKey?.let { key ->
                CompletableDeferred<Long>().also { pendingAcks[key] = it }
            }
            val resultRtt = coroutineScope {
                val udpJob = async(Dispatchers.IO) {
                    val frameBytesLen = frame.toByteArray(Charsets.UTF_8).size
                    if (frameBytesLen > 58_000) return@async null
                    val sent = globalTransport.sendUdpText(host, port, frame)
                    if (!sent) return@async null
                    _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
                    if (sharedAck != null) {
                        val ackedAt = withTimeoutOrNull(1_600L) { sharedAck.await() }
                        if (ackedAt != null) {
                            ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                        } else null
                    } else 1
                }

                val tcpJob = async(Dispatchers.IO) {
                    val sentTcp = sendViaPooledTcp(host, port, frame)
                    if (!sentTcp) return@async null
                    if (sharedAck != null) {
                        val ackedAt = withTimeoutOrNull(2_400L) { sharedAck.await() }
                        if (ackedAt != null) {
                            ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                        } else null
                    } else {
                        ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                    }
                }

                val first = select<Int?> {
                    udpJob.onAwait { res ->
                        if (res != null) {
                            tcpJob.cancel()
                            res
                        } else {
                            tcpJob.await()
                        }
                    }
                    tcpJob.onAwait { res ->
                        if (res != null) {
                            udpJob.cancel()
                            res
                        } else {
                            udpJob.await()
                        }
                    }
                }
                first
            }

            ackKey?.let { pendingAcks.remove(it) }
            if (resultRtt != null) {
                _telemetry.update { it.copy(lastRttMs = resultRtt, activePooledLinks = tcpPool.size) }
            }
            return resultRtt
        }

        // Tor SOCKS5 Onion Path (single circuit-routed TCP socket)
        return try {
            val socket = Socket(Proxy(Proxy.Type.SOCKS, InetSocketAddress(socksHost, socksPort)))
            socket.use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress.createUnresolved(host, port), 15_000)
                s.soTimeout = 12_000
                val writer = PrintWriter(BufferedWriter(OutputStreamWriter(s.getOutputStream())), true)
                writer.println(frame)
                writer.flush()
                val respLine = runCatching { BufferedReader(InputStreamReader(s.getInputStream())).readLine() }.getOrNull()
                if (!respLine.isNullOrBlank()) {
                    val remoteIp = s.inetAddress?.hostAddress ?: host
                    processProtocolLine(respLine, remoteIp, port, replyWriter = null)
                }
            }
            ackKey?.let { pendingAcks.remove(it) }
            val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
            _telemetry.update { it.copy(packetsTx = it.packetsTx + 1, lastRttMs = rttMs) }
            rttMs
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

                // Persistent bidirectional listener on pooled socket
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
            runCatching {
                manager.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, regListener)
            }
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
            runCatching {
                manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discListener)
            }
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
                    val me = currentIdentity ?: return
                    scope.launch {
                        val frame = "HELLO|${me.nodeId}|${me.displayName}|${_telemetry.value.listenPort}|${me.publicKeyHex}|${me.onionAddress}"
                        val rtt = sendPeerFrame(host, port, frame, false)
                        if (rtt != null) {
                            _telemetry.update { it.copy(packetsRx = it.packetsRx + 1) }
                        }
                    }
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
    }
}
