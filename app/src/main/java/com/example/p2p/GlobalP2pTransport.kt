package com.example.p2p

import android.util.Log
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

data class GlobalEndpointInfo(
    val publicIp: String? = null,
    val publicPort: Int = 0,
    val upnpMappedPort: Int = 0,
    val natTraversalReady: Boolean = false,
    val udpListenPort: Int = 42420,
    val activeHolePunches: Int = 0,
    val dhtPeerCount: Int = 0,
    val publicDhtNodesCount: Int = 0,
    val publicDhtBootstrapped: Boolean = false,
    val publicDhtStatus: String = "Public BitTorrent DHT standby",
    val routeStatus: String = "Probing serverless STUN, UPnP & BitTorrent DHT..."
)

data class PeerEndpointCandidate(
    val nodeId: String,
    val displayName: String,
    val lanIp: String?,
    val lanPort: Int,
    val publicIp: String?,
    val publicPort: Int,
    val onionAddress: String?,
    val publicKeyHex: String,
    val lastHeardMs: Long = System.currentTimeMillis()
)

/**
 * Standalone Global Serverless P2P Transport (Zero-Server, Zero-Domain, Tor-Optional):
 * 1. Dedicated SO_REUSEADDR UDP DatagramSocket on same port as TCP P2P listener.
 * 2. Multiplexes RFC 5389 STUN, Mainline BitTorrent BEP-5 Kademlia DHT, LAN Broadcast, Hole-Punch,
 *    and real-time PCM audio frames on ONE bound port so NAT external mappings match across protocols.
 * 3. UPnP IGD SSDP + SOAP AddPortMapping for automatic router port forwarding.
 * 4. Iterative BEP-5 `get_peers` + `announce_peer` lookup by Node ID (no domain or central server needed).
 */
class GlobalP2pTransport {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val random = SecureRandom()

    val mainlineDht = MainlineDhtClient()

    private var udpSocket: DatagramSocket? = null
    private var receiveJob: Job? = null
    private var keepAliveJob: Job? = null

    @Volatile
    private var clearnetAllowed: Boolean = true

    private val pendingStunTx = ConcurrentHashMap<String, (String, Int) -> Unit>()
    val dhtPeers = ConcurrentHashMap<String, PeerEndpointCandidate>()

    private val _info = MutableStateFlow(GlobalEndpointInfo())
    val info: StateFlow<GlobalEndpointInfo> = _info.asStateFlow()

    private var onPacketReceived: (suspend (rawText: String, senderIp: String, senderPort: Int) -> Unit)? = null
    private var onAudioPacketReceived: ((senderNodeId: String, pcmBytes: ByteArray) -> Unit)? = null

    init {
        scope.launch {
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

    fun start(
        preferredPort: Int,
        localNodeId: String,
        allowClearnetDht: Boolean = true,
        onTextFrame: suspend (rawText: String, senderIp: String, senderPort: Int) -> Unit,
        onAudioFrame: (senderNodeId: String, pcmBytes: ByteArray) -> Unit
    ): Int {
        onPacketReceived = onTextFrame
        onAudioPacketReceived = onAudioFrame
        clearnetAllowed = allowClearnetDht

        val sock = udpSocket ?: runCatching {
            DatagramSocket(null).apply {
                reuseAddress = true
                receiveBufferSize = 524_288
                sendBufferSize = 524_288
                bind(InetSocketAddress(preferredPort))
            }
        }.getOrElse {
            DatagramSocket(null).apply {
                reuseAddress = true
                receiveBufferSize = 524_288
                sendBufferSize = 524_288
                bind(InetSocketAddress(0))
            }
        }
        udpSocket = sock
        val boundPort = sock.localPort

        mainlineDht.configure(
            localNodeId = localNodeId,
            socketProvider = { udpSocket },
            isClearnetEnabled = allowClearnetDht
        )

        _info.update { it.copy(udpListenPort = boundPort) }

        if (receiveJob == null || receiveJob?.isActive != true) {
            receiveJob = scope.launch {
                val buf = ByteArray(65_507)
                val packet = DatagramPacket(buf, buf.size)
                while (isActive && !sock.isClosed) {
                    try {
                        packet.setData(buf, 0, buf.size)
                        sock.receive(packet)
                        val len = packet.length
                        if (len <= 0) continue
                        val data = packet.data.copyOf(len)
                        val senderIp = packet.address?.hostAddress ?: continue
                        val senderPort = packet.port

                        // 1. RFC 5389 STUN Binding Response
                        if (len >= 20 && (data[0].toInt() and 0xC0) == 0 &&
                            data[4] == 0x21.toByte() && data[5] == 0x12.toByte() &&
                            data[6] == 0xA4.toByte() && data[7] == 0x42.toByte()
                        ) {
                            handleStunPacket(data)
                            continue
                        }

                        // 2. Binary realtime voice audio frame: "AUD0" + 16-byte nodeId prefix + PCM16
                        if (len > 20 && data[0] == 'A'.code.toByte() && data[1] == 'U'.code.toByte() &&
                            data[2] == 'D'.code.toByte() && data[3] == '0'.code.toByte()
                        ) {
                            val senderNodePrefix = String(data, 4, 16, Charsets.UTF_8).trim()
                            val pcm = data.copyOfRange(20, len)
                            onAudioPacketReceived?.invoke(senderNodePrefix, pcm)
                            continue
                        }

                        // 3. BitTorrent Mainline BEP-5 DHT Bencode KRPC packet ('d' dictionary)
                        if (data[0].toInt().toChar() == 'd' &&
                            mainlineDht.onIncomingUdpPacket(data, len, senderIp, senderPort)
                        ) {
                            continue
                        }

                        // 4. AetherMesh text protocol frame
                        val text = String(data, Charsets.UTF_8).trim()
                        if (text.isNotEmpty()) {
                            scope.launch {
                                runCatching {
                                    onPacketReceived?.invoke(text, senderIp, senderPort)
                                }
                            }
                        }
                    } catch (e: Exception) {
                        if (!sock.isClosed) {
                            Log.w(TAG, "UDP receive warning: ${e.message}")
                            delay(20)
                        }
                    }
                }
            }
        }

        scope.launch {
            if (clearnetAllowed) {
                launch { refreshNatDiscovery(boundPort) }
                launch { mainlineDht.bootstrapAndAnnounceSelf(localNodeId, boundPort) }
            }
        }

        if (keepAliveJob == null || keepAliveJob?.isActive != true) {
            keepAliveJob = scope.launch {
                var ticks = 0
                while (isActive && !sock.isClosed) {
                    delay(15_000)
                    ticks++
                    if (!clearnetAllowed) continue
                    punchKnownPeers(localNodeId, boundPort)
                    gossipDhtToPeers(localNodeId)
                    if (_info.value.publicIp == null || ticks % 8 == 0) {
                        launch { probePublicStun() }
                    }
                    if (!mainlineDht.status.value.isBootstrapped || ticks % 4 == 0) {
                        launch { mainlineDht.bootstrapAndAnnounceSelf(localNodeId, boundPort) }
                    }
                }
            }
        }

        return boundPort
    }

    fun setClearnetEnabled(enabled: Boolean, localNodeId: String?, listenPort: Int) {
        clearnetAllowed = enabled
        mainlineDht.setClearnetEnabled(enabled)
        if (enabled && !localNodeId.isNullOrBlank()) {
            scope.launch {
                launch { refreshNatDiscovery(listenPort) }
                launch { mainlineDht.bootstrapAndAnnounceSelf(localNodeId, listenPort) }
            }
        }
    }

    suspend fun refreshNatDiscovery(boundPort: Int, localNodeId: String? = null) {
        if (!clearnetAllowed) return
        _info.update { it.copy(routeStatus = "Discovering global IP via STUN, UPnP & BitTorrent DHT...") }
        val stunMapped = probePublicStun()
        val upnpMapped = runCatching { tryUpnpPortMapping(boundPort) }.getOrNull()
        if (!localNodeId.isNullOrBlank()) {
            scope.launch { mainlineDht.bootstrapAndAnnounceSelf(localNodeId, boundPort) }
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

    fun registerPeerCandidate(candidate: PeerEndpointCandidate) {
        val existing = dhtPeers[candidate.nodeId]
        val merged = if (existing == null) {
            candidate
        } else {
            existing.copy(
                displayName = candidate.displayName.ifBlank { existing.displayName },
                lanIp = candidate.lanIp ?: existing.lanIp,
                lanPort = if (candidate.lanPort > 0) candidate.lanPort else existing.lanPort,
                publicIp = candidate.publicIp ?: existing.publicIp,
                publicPort = if (candidate.publicPort > 0) candidate.publicPort else existing.publicPort,
                onionAddress = candidate.onionAddress ?: existing.onionAddress,
                publicKeyHex = if (candidate.publicKeyHex != candidate.nodeId && candidate.publicKeyHex.length > 16) {
                    candidate.publicKeyHex
                } else {
                    existing.publicKeyHex
                },
                lastHeardMs = System.currentTimeMillis()
            )
        }
        dhtPeers[candidate.nodeId] = merged
        _info.update { it.copy(dhtPeerCount = dhtPeers.size) }
    }

    fun sendUdpText(host: String, port: Int, text: String): Boolean {
        val sock = udpSocket ?: return false
        if (sock.isClosed || host.isBlank() || port !in 1..65535 || host.endsWith(".onion", true)) return false
        return runCatching {
            val bytes = text.toByteArray(Charsets.UTF_8)
            if (bytes.size > 60_000) return false
            val addr = InetAddress.getByName(host)
            sock.send(DatagramPacket(bytes, bytes.size, addr, port))
            true
        }.getOrDefault(false)
    }

    fun punchEndpoint(host: String, port: Int, localNodeId: String, listenPort: Int) {
        if (!clearnetAllowed || host.isBlank() || port !in 1..65535 || host.endsWith(".onion", true)) return
        val pub = _info.value
        val frame = "PUNCH|$localNodeId|$listenPort|${pub.publicIp ?: ""}|${pub.publicPort}"
        sendUdpText(host, port, frame)
    }

    fun broadcastLanFrame(port: Int, text: String) {
        val sock = udpSocket ?: return
        if (sock.isClosed) return
        runCatching {
            sock.broadcast = true
            val bytes = text.toByteArray(Charsets.UTF_8)
            sock.send(DatagramPacket(bytes, bytes.size, InetAddress.getByName("255.255.255.255"), port))
            NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.interfaceAddresses }
                .mapNotNull { it.broadcast }
                .forEach { bcast ->
                    runCatching {
                        sock.send(DatagramPacket(bytes, bytes.size, bcast, port))
                    }
                }
        }
    }

    fun sendUdpAudioFrame(host: String, port: Int, localNodeId: String, pcmBytes: ByteArray): Boolean {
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

    fun punchKnownPeers(localNodeId: String, listenPort: Int) {
        val pub = _info.value
        var punches = 0
        dhtPeers.values.forEach { peer ->
            if (peer.nodeId == localNodeId) return@forEach
            val punchFrame = "PUNCH|$localNodeId|$listenPort|${pub.publicIp ?: ""}|${pub.publicPort}"
            peer.lanIp?.takeIf { !it.endsWith(".onion", true) }?.let {
                if (sendUdpText(it, peer.lanPort, punchFrame)) punches++
            }
            peer.publicIp?.takeIf { it.isNotBlank() && peer.publicPort > 0 && it != peer.lanIp }?.let {
                if (sendUdpText(it, peer.publicPort, punchFrame)) punches++
            }
        }
        _info.update { it.copy(activeHolePunches = punches) }
    }

    private fun gossipDhtToPeers(localNodeId: String) {
        if (dhtPeers.isEmpty()) return
        val entries = dhtPeers.values
            .filter { it.nodeId != localNodeId && !it.publicIp.isNullOrBlank() && it.publicPort > 0 }
            .take(12)
            .joinToString(";") { p ->
                "${p.nodeId},${p.displayName.replace(",", " ").replace(";", " ")},${p.publicIp},${p.publicPort},${p.publicKeyHex}"
            }
        if (entries.isBlank()) return
        val frame = "DHT_SYNC|$localNodeId|$entries"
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

    private suspend fun probePublicStun(): Pair<String, Int>? {
        val sock = udpSocket ?: return null
        for ((host, port) in PUBLIC_STUN_SERVERS) {
            val result = runCatching {
                val txId = ByteArray(12).also { random.nextBytes(it) }
                val txHex = txId.joinToString("") { "%02x".format(it) }
                var mapped: Pair<String, Int>? = null
                pendingStunTx[txHex] = { ip, p -> mapped = ip to p }

                val req = ByteBuffer.allocate(20).apply {
                    putShort(0x0001)
                    putShort(0x0000)
                    putInt(STUN_MAGIC_COOKIE)
                    put(txId)
                }.array()

                val addr = InetAddress.getByName(host)
                sock.send(DatagramPacket(req, req.size, addr, port))
                val deadline = System.currentTimeMillis() + 1_100L
                while (mapped == null && System.currentTimeMillis() < deadline) {
                    delay(30)
                }
                pendingStunTx.remove(txHex)
                mapped
            }.getOrNull()
            if (result != null) {
                _info.update {
                    it.copy(
                        publicIp = result.first,
                        publicPort = result.second,
                        natTraversalReady = true
                    )
                }
                return result
            }
        }
        return null
    }

    private fun handleStunPacket(data: ByteArray) {
        if (data.size < 20) return
        val buf = ByteBuffer.wrap(data)
        val msgType = buf.short.toInt() and 0xFFFF
        val msgLen = buf.short.toInt() and 0xFFFF
        val magic = buf.int
        val txId = ByteArray(12).also { buf.get(it) }
        val txHex = txId.joinToString("") { "%02x".format(it) }

        if (msgType != 0x0101 || magic != STUN_MAGIC_COOKIE) return

        var offset = 20
        val end = (20 + msgLen).coerceAtMost(data.size)
        while (offset + 4 <= end) {
            val attrType = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            val attrLen = ((data[offset + 2].toInt() and 0xFF) shl 8) or (data[offset + 3].toInt() and 0xFF)
            val valStart = offset + 4
            if (valStart + attrLen > end) break

            if ((attrType == 0x0020 || attrType == 0x0001) && attrLen >= 8 && data[valStart + 1] == 0x01.toByte()) {
                val rawPort = ((data[valStart + 2].toInt() and 0xFF) shl 8) or (data[valStart + 3].toInt() and 0xFF)
                val port = if (attrType == 0x0020) rawPort xor (STUN_MAGIC_COOKIE ushr 16) else rawPort
                val ipBytes = ByteArray(4)
                val cookieBytes = ByteBuffer.allocate(4).putInt(STUN_MAGIC_COOKIE).array()
                for (i in 0 until 4) {
                    val b = data[valStart + 4 + i].toInt() and 0xFF
                    ipBytes[i] = if (attrType == 0x0020) (b xor (cookieBytes[i].toInt() and 0xFF)).toByte() else b.toByte()
                }
                val ip = InetAddress.getByAddress(ipBytes).hostAddress
                if (!ip.isNullOrBlank() && port > 0) {
                    pendingStunTx[txHex]?.invoke(ip, port)
                    return
                }
            }
            val paddedLen = (attrLen + 3) and 0xFFFC
            offset = valStart + paddedLen
        }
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
        val descXml = (URL(descUrl).openConnection() as HttpURLConnection).run {
            connectTimeout = 2_000
            readTimeout = 2_000
            try {
                inputStream.bufferedReader().use { it.readText() }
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

    fun shutdown() {
        keepAliveJob?.cancel()
        receiveJob?.cancel()
        runCatching { udpSocket?.close() }
        udpSocket = null
    }

    companion object {
        private const val TAG = "GlobalP2pTransport"
        private const val STUN_MAGIC_COOKIE = 0x2112A442
        private val PUBLIC_STUN_SERVERS = listOf(
            "stun.l.google.com" to 19302,
            "stun1.l.google.com" to 19302,
            "stun.cloudflare.com" to 3478,
            "stun.stunprotocol.org" to 3478
        )
    }
}
