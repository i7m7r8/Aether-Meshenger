package com.example.p2p

import android.util.Log
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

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
        if (length <= 0) return null
        val cursor = intArrayOf(0)
        return runCatching { readValue(data, length, cursor) }.getOrNull()
    }

    private fun readValue(data: ByteArray, limit: Int, cursor: IntArray): BencodeValue {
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
                    list.add(readValue(data, limit, cursor))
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
                    val valItem = readValue(data, limit, cursor)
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
        var len = 0
        while (pos < limit && data[pos].toInt().toChar() in '0'..'9') {
            len = len * 10 + (data[pos].toInt().toChar() - '0')
            pos++
        }
        if (pos >= limit || data[pos].toInt().toChar() != ':') {
            throw IllegalArgumentException("Missing ':' at $pos")
        }
        pos++
        if (len < 0 || pos + len > limit) {
            throw IllegalArgumentException("Invalid byte string length $len")
        }
        val slice = data.copyOfRange(pos, pos + len)
        cursor[0] = pos + len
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
    val statusText: String = "Public BitTorrent BEP-5 DHT standby"
)

/**
 * Pure-Kotlin Free-Forever Mainline BitTorrent Kademlia BEP-5 DHT Client.
 * Multiplexes UDP KRPC queries (`ping`, `find_node`, `get_peers`, `announce_peer`) on the SAME
 * UDP DatagramSocket used by GlobalP2pTransport so external NAT mappings match AetherMesh P2P.
 * Zero servers, zero domains, zero hosting. Automatically silenced in Ultra-Paranoid Tor mode.
 */
class MainlineDhtClient {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val txSeq = AtomicInteger(1)
    private val random = SecureRandom()

    @Volatile
    private var localDhtId: ByteArray = ByteArray(20).also { random.nextBytes(it) }

    @Volatile
    private var udpSocketProvider: (() -> DatagramSocket?)? = null

    @Volatile
    private var enabled: Boolean = true

    private val routingTable = ConcurrentHashMap<String, DhtNodeEntry>()
    private val pendingQueries = ConcurrentHashMap<String, CompletableDeferred<BencodeValue.BDict>>()
    private val writeTokens = ConcurrentHashMap<String, ByteArray>()
    private val discoveredEndpointsByInfoHash = ConcurrentHashMap<String, MutableSet<InetSocketAddress>>()

    private val _status = MutableStateFlow(PublicDhtStatus())
    val status: StateFlow<PublicDhtStatus> = _status.asStateFlow()

    fun configure(
        localNodeId: String,
        socketProvider: () -> DatagramSocket?,
        isClearnetEnabled: Boolean
    ) {
        localDhtId = deriveDhtSelfId(localNodeId)
        udpSocketProvider = socketProvider
        enabled = isClearnetEnabled
        if (!isClearnetEnabled) {
            _status.update {
                it.copy(
                    isBootstrapped = false,
                    statusText = "Public BitTorrent DHT paused (Tor Onion-only)"
                )
            }
        }
    }

    fun setClearnetEnabled(isClearnetEnabled: Boolean) {
        enabled = isClearnetEnabled
        if (!isClearnetEnabled) {
            _status.update {
                it.copy(
                    isBootstrapped = false,
                    statusText = "Public BitTorrent DHT paused (Tor Onion-only)"
                )
            }
        } else {
            _status.update {
                it.copy(statusText = "Public BitTorrent BEP-5 DHT active")
            }
        }
    }

    fun onIncomingUdpPacket(data: ByteArray, length: Int, senderIp: String, senderPort: Int): Boolean {
        if (length < 5 || data[0].toInt().toChar() != 'd') return false
        val root = BencodeCodec.decode(data, length) as? BencodeValue.BDict ?: return false
        val y = (root.entries["y"] as? BencodeValue.BBytes)?.utf8 ?: return false
        if (y !in setOf("r", "q", "e")) return false

        val tHex = (root.entries["t"] as? BencodeValue.BBytes)?.bytes?.toHex()

        when (y) {
            "r" -> {
                val rDict = root.entries["r"] as? BencodeValue.BDict ?: return true
                val remoteId = (rDict.entries["id"] as? BencodeValue.BBytes)?.bytes
                if (remoteId != null && remoteId.size == 20) {
                    addRoutingNode(DhtNodeEntry(remoteId, senderIp, senderPort))
                }
                val token = (rDict.entries["token"] as? BencodeValue.BBytes)?.bytes
                if (token != null && token.isNotEmpty()) {
                    writeTokens["$senderIp:$senderPort"] = token
                }
                val compactNodes = (rDict.entries["nodes"] as? BencodeValue.BBytes)?.bytes
                if (compactNodes != null) {
                    decodeCompactNodes(compactNodes).forEach { addRoutingNode(it) }
                }
                if (tHex != null) {
                    pendingQueries.remove(tHex)?.complete(rDict)
                }
            }
            "q" -> {
                // Respond cleanly to incoming DHT ping / find_node queries so routing neighbors keep us alive!
                val q = (root.entries["q"] as? BencodeValue.BBytes)?.utf8
                val tBytes = (root.entries["t"] as? BencodeValue.BBytes)?.bytes ?: return true
                val aDict = root.entries["a"] as? BencodeValue.BDict
                val queryNodeId = (aDict?.entries?.get("id") as? BencodeValue.BBytes)?.bytes
                if (queryNodeId != null && queryNodeId.size == 20) {
                    addRoutingNode(DhtNodeEntry(queryNodeId, senderIp, senderPort))
                }
                val respDict = when (q) {
                    "ping" -> BencodeCodec.dictOf(
                        "t" to BencodeCodec.bytes(tBytes),
                        "y" to BencodeCodec.str("r"),
                        "r" to BencodeCodec.dictOf("id" to BencodeCodec.bytes(localDhtId))
                    )
                    "find_node", "get_peers" -> {
                        val target = (aDict?.entries?.get("target") as? BencodeValue.BBytes)?.bytes
                            ?: (aDict?.entries?.get("info_hash") as? BencodeValue.BBytes)?.bytes
                            ?: localDhtId
                        val closest = closestNodes(target, 8)
                        val rMap = linkedMapOf<String, BencodeValue>(
                            "id" to BencodeCodec.bytes(localDhtId),
                            "nodes" to BencodeCodec.bytes(encodeCompactNodes(closest))
                        )
                        if (q == "get_peers") {
                            rMap["token"] = BencodeCodec.str("am")
                        }
                        BencodeCodec.dictOf(
                            "t" to BencodeCodec.bytes(tBytes),
                            "y" to BencodeCodec.str("r"),
                            "r" to BencodeValue.BDict(rMap)
                        )
                    }
                    else -> null
                }
                if (respDict != null) {
                    sendRawUdp(senderIp, senderPort, BencodeCodec.encode(respDict))
                }
            }
            "e" -> {
                if (tHex != null) pendingQueries.remove(tHex)?.cancel()
            }
        }
        return true
    }

    suspend fun bootstrapAndAnnounceSelf(localNodeId: String, listenPort: Int) {
        if (!enabled || listenPort !in 1..65535) return
        localDhtId = deriveDhtSelfId(localNodeId)

        _status.update { it.copy(statusText = "Bootstrapping free public BitTorrent DHT routers...") }

        coroutineScope {
            PUBLIC_DHT_ROUTERS.map { (host, port) ->
                async(Dispatchers.IO) {
                    val addr = runCatching { InetAddress.getByName(host).hostAddress }.getOrNull() ?: return@async
                    sendFindNode(addr, port, localDhtId, timeoutMs = 1_600L)
                }
            }.awaitAll()
        }

        // Hop 2: expand Kademlia buckets via closest returned routers
        val hop1 = closestNodes(localDhtId, 6)
        if (hop1.isNotEmpty()) {
            coroutineScope {
                hop1.map { node ->
                    async(Dispatchers.IO) {
                        sendFindNode(node.ip, node.port, localDhtId, timeoutMs = 1_200L)
                    }
                }.awaitAll()
            }
        }

        val ownInfoHash = derivePeerInfoHash(localNodeId)
        val announcedCount = announceInfoHash(ownInfoHash, listenPort) +
            announceInfoHash(GLOBAL_MESH_INFO_HASH, listenPort)

        _status.update {
            val nodeCount = routingTable.size
            val ok = nodeCount > 0
            it.copy(
                isBootstrapped = ok,
                routingNodesCount = nodeCount,
                announcedSwarmKeys = if (ok) 2 else it.announcedSwarmKeys,
                lastAnnounceAtMs = if (announcedCount > 0) System.currentTimeMillis() else it.lastAnnounceAtMs,
                statusText = if (ok) {
                    "Public BEP-5 DHT Live ($nodeCount nodes • $announcedCount announced)"
                } else {
                    "Public DHT unreachable (LAN/UDP fallback active)"
                }
            )
        }
    }

    suspend fun lookupPeerEndpoints(targetNodeId: String): List<InetSocketAddress> {
        if (!enabled || targetNodeId.isBlank()) return emptyList()
        val infoHash = derivePeerInfoHash(targetNodeId.trim())
        val found = ConcurrentHashMap.newKeySet<InetSocketAddress>()

        // Seed from closest routing table nodes or fall back to public routers
        val initialNodes = closestNodes(infoHash, 8).ifEmpty {
            PUBLIC_DHT_ROUTERS.mapNotNull { (host, port) ->
                runCatching { InetAddress.getByName(host).hostAddress }.getOrNull()?.let { ip ->
                    DhtNodeEntry(ByteArray(20), ip, port)
                }
            }
        }

        val queried = ConcurrentHashMap.newKeySet<String>()
        val hop1Closer = ConcurrentHashMap.newKeySet<DhtNodeEntry>()

        coroutineScope {
            initialNodes.map { node ->
                async(Dispatchers.IO) {
                    if (!queried.add(node.key)) return@async
                    val r = sendGetPeers(node.ip, node.port, infoHash, timeoutMs = 1_300L) ?: return@async
                    val vals = extractCompactValues(r)
                    found.addAll(vals)
                    val nodesBytes = (r.entries["nodes"] as? BencodeValue.BBytes)?.bytes
                    if (nodesBytes != null) {
                        hop1Closer.addAll(decodeCompactNodes(nodesBytes))
                    }
                }
            }.awaitAll()
        }

        // Hop 2 iterative Kademlia lookup against closest nodes for global accuracy
        val sortedHop2 = hop1Closer
            .filterNot { queried.contains(it.key) }
            .sortedBy { xorDistanceCompare(it.nodeId, infoHash) }
            .take(8)

        if (sortedHop2.isNotEmpty()) {
            coroutineScope {
                sortedHop2.map { node ->
                    async(Dispatchers.IO) {
                        if (!queried.add(node.key)) return@async
                        val r = sendGetPeers(node.ip, node.port, infoHash, timeoutMs = 1_200L) ?: return@async
                        found.addAll(extractCompactValues(r))
                    }
                }.awaitAll()
            }
        }

        if (found.isNotEmpty()) {
            val hashHex = infoHash.toHex()
            discoveredEndpointsByInfoHash.getOrPut(hashHex) { ConcurrentHashMap.newKeySet() }.addAll(found)
            _status.update { it.copy(resolvedPeersCount = found.size) }
        }
        return found.toList()
    }

    suspend fun lookupGlobalMeshEndpoints(): List<InetSocketAddress> {
        if (!enabled) return emptyList()
        val nodes = closestNodes(GLOBAL_MESH_INFO_HASH, 8)
        if (nodes.isEmpty()) return emptyList()
        val found = ConcurrentHashMap.newKeySet<InetSocketAddress>()
        coroutineScope {
            nodes.map { node ->
                async(Dispatchers.IO) {
                    val r = sendGetPeers(node.ip, node.port, GLOBAL_MESH_INFO_HASH, timeoutMs = 1_200L) ?: return@async
                    found.addAll(extractCompactValues(r))
                }
            }.awaitAll()
        }
        return found.toList()
    }

    private suspend fun announceInfoHash(infoHash: ByteArray, listenPort: Int): Int {
        val candidates = closestNodes(infoHash, 8)
        if (candidates.isEmpty()) return 0
        var acks = 0
        coroutineScope {
            val results = candidates.map { node ->
                async(Dispatchers.IO) {
                    val r = sendGetPeers(node.ip, node.port, infoHash, timeoutMs = 1_100L) ?: return@async false
                    val token = (r.entries["token"] as? BencodeValue.BBytes)?.bytes
                        ?: writeTokens[node.key]
                        ?: return@async false
                    sendAnnouncePeer(node.ip, node.port, infoHash, listenPort, token)
                    true
                }
            }.awaitAll()
            acks = results.count { it }
        }
        return acks
    }

    private suspend fun sendFindNode(ip: String, port: Int, target: ByteArray, timeoutMs: Long): BencodeValue.BDict? {
        val tx = nextTxId()
        val txHex = tx.toHex()
        val deferred = CompletableDeferred<BencodeValue.BDict>()
        pendingQueries[txHex] = deferred

        val req = BencodeCodec.dictOf(
            "t" to BencodeCodec.bytes(tx),
            "y" to BencodeCodec.str("q"),
            "q" to BencodeCodec.str("find_node"),
            "a" to BencodeCodec.dictOf(
                "id" to BencodeCodec.bytes(localDhtId),
                "target" to BencodeCodec.bytes(target)
            )
        )
        if (!sendRawUdp(ip, port, BencodeCodec.encode(req))) {
            pendingQueries.remove(txHex)
            return null
        }
        val res = withTimeoutOrNull(timeoutMs) { deferred.await() }
        pendingQueries.remove(txHex)
        return res
    }

    private suspend fun sendGetPeers(ip: String, port: Int, infoHash: ByteArray, timeoutMs: Long): BencodeValue.BDict? {
        val tx = nextTxId()
        val txHex = tx.toHex()
        val deferred = CompletableDeferred<BencodeValue.BDict>()
        pendingQueries[txHex] = deferred

        val req = BencodeCodec.dictOf(
            "t" to BencodeCodec.bytes(tx),
            "y" to BencodeCodec.str("q"),
            "q" to BencodeCodec.str("get_peers"),
            "a" to BencodeCodec.dictOf(
                "id" to BencodeCodec.bytes(localDhtId),
                "info_hash" to BencodeCodec.bytes(infoHash)
            )
        )
        if (!sendRawUdp(ip, port, BencodeCodec.encode(req))) {
            pendingQueries.remove(txHex)
            return null
        }
        val res = withTimeoutOrNull(timeoutMs) { deferred.await() }
        pendingQueries.remove(txHex)
        return res
    }

    private fun sendAnnouncePeer(
        ip: String,
        port: Int,
        infoHash: ByteArray,
        listenPort: Int,
        token: ByteArray
    ): Boolean {
        val tx = nextTxId()
        val req = BencodeCodec.dictOf(
            "t" to BencodeCodec.bytes(tx),
            "y" to BencodeCodec.str("q"),
            "q" to BencodeCodec.str("announce_peer"),
            "a" to BencodeCodec.dictOf(
                "id" to BencodeCodec.bytes(localDhtId),
                "implied_port" to BencodeValue.BInt(1L),
                "info_hash" to BencodeCodec.bytes(infoHash),
                "port" to BencodeValue.BInt(listenPort.toLong()),
                "token" to BencodeCodec.bytes(token)
            )
        )
        return sendRawUdp(ip, port, BencodeCodec.encode(req))
    }

    private fun sendRawUdp(ip: String, port: Int, bytes: ByteArray): Boolean {
        val sock = udpSocketProvider?.invoke() ?: return false
        if (sock.isClosed || port !in 1..65535) return false
        return runCatching {
            val addr = InetAddress.getByName(ip)
            sock.send(DatagramPacket(bytes, bytes.size, addr, port))
            true
        }.getOrElse {
            Log.v(TAG, "DHT send skipped for $ip:$port (${it.message})")
            false
        }
    }

    private fun addRoutingNode(entry: DhtNodeEntry) {
        if (entry.port !in 1..65535) return
        if (routingTable.size >= 96 && !routingTable.containsKey(entry.key)) {
            val oldest = routingTable.values.minByOrNull { it.lastSeenMs }
            if (oldest != null) routingTable.remove(oldest.key)
        }
        routingTable[entry.key] = entry
        _status.update { it.copy(routingNodesCount = routingTable.size) }
    }

    private fun closestNodes(target: ByteArray, count: Int): List<DhtNodeEntry> {
        return routingTable.values
            .sortedWith { a, b -> xorDistanceCompare(xorBytes(a.nodeId, target), xorBytes(b.nodeId, target)) }
            .take(count)
    }

    private fun nextTxId(): ByteArray {
        val v = txSeq.getAndIncrement()
        return byteArrayOf(((v shr 8) and 0xFF).toByte(), (v and 0xFF).toByte())
    }

    companion object {
        private const val TAG = "MainlineDhtClient"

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
            return sha1("aethermesh-node-v1:${nodeId.trim()}".toByteArray(Charsets.UTF_8))
        }

        fun deriveDhtSelfId(nodeId: String): ByteArray {
            return sha1("aethermesh-dht-id:$nodeId".toByteArray(Charsets.UTF_8))
        }

        fun sha1(input: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-1").digest(input)

        fun decodeCompactNodes(raw: ByteArray): List<DhtNodeEntry> {
            val out = ArrayList<DhtNodeEntry>(raw.size / 26)
            var i = 0
            while (i + 26 <= raw.size) {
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

        fun extractCompactValues(rDict: BencodeValue.BDict): List<InetSocketAddress> {
            val list = (rDict.entries["values"] as? BencodeValue.BList)?.items ?: return emptyList()
            val out = ArrayList<InetSocketAddress>(list.size)
            for (item in list) {
                val b = (item as? BencodeValue.BBytes)?.bytes ?: continue
                if (b.size == 6) {
                    val ipBytes = b.copyOfRange(0, 4)
                    val port = ((b[4].toInt() and 0xFF) shl 8) or (b[5].toInt() and 0xFF)
                    val addr = runCatching { InetAddress.getByAddress(ipBytes) }.getOrNull()
                    if (addr != null && port in 1..65535) {
                        out.add(InetSocketAddress(addr, port))
                    }
                }
            }
            return out
        }

        private fun xorBytes(a: ByteArray, b: ByteArray): ByteArray {
            val len = minOf(a.size, b.size)
            return ByteArray(len) { idx -> (a[idx].toInt() xor b[idx].toInt()).toByte() }
        }

        private fun xorDistanceCompare(d1: ByteArray, d2: ByteArray): Int {
            val len = minOf(d1.size, d2.size)
            for (i in 0 until len) {
                val a = d1[i].toInt() and 0xFF
                val b = d2[i].toInt() and 0xFF
                if (a != b) return a.compareTo(b)
            }
            return 0
        }

        private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
    }
}
