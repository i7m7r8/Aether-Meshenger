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
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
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

    private val _events = MutableSharedFlow<IncomingP2pEvent>(extraBufferCapacity = 64)
    val events: SharedFlow<IncomingP2pEvent> = _events.asSharedFlow()

    private var currentIdentity: LocalIdentityEntity? = null
    private var swarmPieceProvider: (suspend (cid: String, pieceIndex: Int) -> String?)? = null
    private var audioFrameListener: ((senderNodeId: String, pcmBytes: ByteArray) -> Unit)? = null

    private val dedupCache = ConcurrentHashMap<String, Long>()
    private val pendingAcks = ConcurrentHashMap<String, CompletableDeferred<Long>>()
    private val pendingSwarmPieces = ConcurrentHashMap<String, CompletableDeferred<String?>>()

    init {
        scope.launch {
            globalTransport.info.collect { nat ->
                _telemetry.update { cur ->
                    cur.copy(
                        publicIp = nat.publicIp,
                        publicPort = nat.publicPort,
                        upnpMappedPort = nat.upnpMappedPort,
                        natTraversalReady = nat.natTraversalReady,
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
            startTcpAndUdpServers(identity)
        }
        val lanIp = resolveLocalIpv4()
        _telemetry.update {
            it.copy(
                localLanIp = lanIp,
                statusBanner = if (useTorSocks && it.torSocksPort > 0) {
                    "Tor SOCKS5 :${it.torSocksPort} Active"
                } else if (it.publicIp != null) {
                    "Global P2P Online (${it.publicIp}:${it.publicPort})"
                } else {
                    "Standalone P2P Listening on $lanIp:${it.listenPort}"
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
            globalTransport.refreshNatDiscovery(port)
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
        if (torParanoid) {
            stopNsd()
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
                statusBanner = when {
                    torParanoid && activeSocks && torBootstrapped -> "Ultra-Paranoid Tor SOCKS5 :$socksPort Ready"
                    torParanoid && activeSocks -> "Bootstrapping Optional Tor Circuit..."
                    torParanoid -> "Ultra-Paranoid Mode (Clearnet NSD Locked)"
                    nat.publicIp != null -> "Standalone Global P2P (${nat.publicIp}:${nat.publicPort})"
                    else -> "Standalone P2P Mesh Online (${it.localLanIp}:${it.listenPort})"
                }
            )
        }
    }

    private fun startTcpAndUdpServers(identity: LocalIdentityEntity) {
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
                _telemetry.update { it.copy(localLanIp = resolveLocalIpv4()) }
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
            s.soTimeout = 15_000
            val reader = BufferedReader(InputStreamReader(s.getInputStream()), 65_536)
            val writer = PrintWriter(s.getOutputStream(), true)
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
                replyWriter.println(payload)
                replyWriter.flush()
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
                            measuredLatencyMs = 6
                        )
                    )
                }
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
                // ENCMEDIA|msgId|chatId|senderNodeId|senderPubKey|senderName|encryptedEnvelopeBase64|blockHash|timestamp|peerKeyHint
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
            else -> null
        }

        val startNs = System.nanoTime()

        // Try UDP first when not forced through Tor SOCKS5 (works through UDP NAT hole-punching!)
        if (!shouldUseSocks && !isOnionHost) {
            val udpAck = if (ackKey != null) {
                CompletableDeferred<Long>().also { pendingAcks[ackKey] = it }
            } else null

            val sentUdp = globalTransport.sendUdpText(host, port, frame)
            if (sentUdp) {
                _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
            }
            // Wait briefly for UDP ACK if sent (for fast NAT paths, avoids redundant TCP delay)
            if (sentUdp && udpAck != null) {
                val ackedAt = withTimeoutOrNull(900L) { udpAck.await() }
                if (ackedAt != null) {
                    return ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                }
            }
        }

        // TCP path (reliable for large ENCMEDIA payloads and Tor SOCKS5)
        return try {
            val socket = if (shouldUseSocks) {
                Socket(Proxy(Proxy.Type.SOCKS, InetSocketAddress(socksHost, socksPort)))
            } else {
                Socket()
            }
            socket.use { s ->
                val target = if (shouldUseSocks) {
                    InetSocketAddress.createUnresolved(host, port)
                } else {
                    InetSocketAddress(host, port)
                }
                s.connect(target, if (shouldUseSocks) 15_000 else 3_000)
                s.soTimeout = if (shouldUseSocks) 12_000 else 4_000
                val writer = PrintWriter(s.getOutputStream(), true)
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
            _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
            rttMs
        } catch (_: Exception) {
            ackKey?.let { pendingAcks.remove(it) }
            null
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
                        // Send HELLO so peer responds with HELLO_ACK carrying real nodeId & publicKeyHex!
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
