package com.example.p2p

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.util.Log
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.LocalIdentityEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket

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
        val messageId: String,
        val plaintextContent: String,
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
        } else {
            stopNsd()
        }
    }

    fun refreshGlobalNat() {
        val port = _telemetry.value.listenPort
        scope.launch {
            globalTransport.refreshNatDiscovery(port)
            currentIdentity?.let { globalTransport.punchKnownPeers(it.nodeId, port) }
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
                val ss = runCatching { ServerSocket(identity.listenPort) }
                    .getOrElse { ServerSocket(0) }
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

    private suspend fun handleIncomingTcpClient(socket: Socket) {
        socket.use { s ->
            s.soTimeout = 12_000
            val reader = BufferedReader(InputStreamReader(s.getInputStream()))
            val writer = PrintWriter(s.getOutputStream(), true)
            val line = reader.readLine() ?: return
            _telemetry.update { it.copy(packetsRx = it.packetsRx + 1) }
            val remoteIp = s.inetAddress?.hostAddress ?: "127.0.0.1"
            processProtocolLine(line, remoteIp, s.port, writer)
        }
    }

    private suspend fun processProtocolLine(
        line: String,
        remoteIp: String,
        remoteUdpPort: Int,
        replyWriter: PrintWriter?
    ) {
        val parts = line.split("|")
        val reply: (String) -> Unit = { payload ->
            if (replyWriter != null) {
                replyWriter.println(payload)
                replyWriter.flush()
            } else {
                globalTransport.sendUdpText(remoteIp, remoteUdpPort, payload)
            }
        }

        when (parts.firstOrNull()) {
            "PING" -> reply("PONG|${currentIdentity?.nodeId ?: "node"}")
            "PUNCH" -> if (parts.size >= 3) {
                val peerNode = parts[1]
                val peerPort = parts[2].toIntOrNull() ?: remoteUdpPort
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = peerNode,
                        displayName = "Mesh Node ${peerNode.take(6)}",
                        lanIp = remoteIp,
                        lanPort = peerPort,
                        publicIp = remoteIp,
                        publicPort = remoteUdpPort,
                        onionAddress = null,
                        publicKeyHex = peerNode
                    )
                )
                reply("PUNCH_ACK|${currentIdentity?.nodeId ?: ""}|${_telemetry.value.listenPort}")
            }
            "HELLO" -> if (parts.size >= 6) {
                val nodeId = parts[1]
                val port = parts[3].toIntOrNull() ?: 42420
                globalTransport.registerPeerCandidate(
                    PeerEndpointCandidate(
                        nodeId = nodeId,
                        displayName = parts[2],
                        lanIp = remoteIp,
                        lanPort = port,
                        publicIp = remoteIp,
                        publicPort = port,
                        onionAddress = parts[5],
                        publicKeyHex = parts[4]
                    )
                )
                reply("HELLO_ACK|${currentIdentity?.nodeId ?: ""}|${currentIdentity?.displayName ?: "Node"}|${currentIdentity?.publicKeyHex ?: ""}")
                _events.emit(
                    IncomingP2pEvent.PeerDiscovered(
                        nodeId = nodeId,
                        displayName = parts[2],
                        ipAddress = remoteIp,
                        port = port,
                        publicKeyHex = parts[4],
                        onionAddress = parts[5],
                        measuredLatencyMs = 8
                    )
                )
            }
            "ENCMSG" -> if (parts.size >= 9) {
                val senderNodeId = parts[2]
                val senderPubKey = parts[3]
                val cipherText = parts[6]
                val me = currentIdentity
                val decryptedText = if (me != null) {
                    runCatching {
                        val (sessionKey, _) = QuantumCryptoEngine.deriveHybridSessionKey(me.publicKeyHex, senderPubKey)
                        String(QuantumCryptoEngine.decryptAesGcm(cipherText, sessionKey), Charsets.UTF_8)
                    }.getOrElse { cipherText }
                } else {
                    cipherText
                }
                reply("MSG_ACK|${parts[5]}")
                _events.emit(
                    IncomingP2pEvent.MessageReceived(
                        chatId = parts[1],
                        senderNodeId = senderNodeId,
                        senderName = parts[4],
                        messageId = parts[5],
                        plaintextContent = decryptedText,
                        blockHash = parts[7],
                        timestamp = parts[8].toLongOrNull() ?: System.currentTimeMillis()
                    )
                )
            }
            "CALL" -> if (parts.size >= 5) {
                reply("CALL_ACK|${parts[1]}|${parts[4]}")
                _events.emit(
                    IncomingP2pEvent.CallSignalReceived(
                        peerNodeId = parts[1],
                        peerName = parts[2],
                        isVideo = parts[3] == "VIDEO",
                        action = parts[4]
                    )
                )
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
        }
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

        if (!shouldUseSocks && !isOnionHost) {
            globalTransport.sendUdpText(host, port, frame)
        }

        val startNs = System.nanoTime()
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
                s.connect(target, if (shouldUseSocks) 15_000 else 2_500)
                s.soTimeout = if (shouldUseSocks) 10_000 else 2_500
                val writer = PrintWriter(s.getOutputStream(), true)
                writer.println(frame)
                writer.flush()
                runCatching { BufferedReader(InputStreamReader(s.getInputStream())).readLine() }
            }
            val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
            _telemetry.update { it.copy(packetsTx = it.packetsTx + 1) }
            rttMs
        } catch (_: Exception) {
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
                    val suffix = resolved.serviceName.removePrefix("Aether-")
                    val pseudoId = "${suffix.padEnd(8, '0')}aetherlan$port"
                    scope.launch {
                        val rtt = sendPeerFrame(host, port, "PING|${currentIdentity?.nodeId ?: ""}", false) ?: 12
                        _events.emit(
                            IncomingP2pEvent.PeerDiscovered(
                                nodeId = pseudoId,
                                displayName = "LAN Peer (${resolved.serviceName})",
                                ipAddress = host,
                                port = port,
                                publicKeyHex = pseudoId,
                                onionAddress = "${pseudoId.take(16)}.onion",
                                measuredLatencyMs = rtt
                            )
                        )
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
        stopNsd()
        acceptJob?.cancel()
        globalTransport.shutdown()
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    private fun resolveLocalIpv4(): String {
        return try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return "127.0.0.1"
            for (intf in interfaces) {
                if (!intf.isUp || intf.isLoopback) continue
                for (addr in intf.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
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
