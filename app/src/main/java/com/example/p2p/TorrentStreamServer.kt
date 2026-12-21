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
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.min

internal data class TorrentStreamRoute(val infoHash: String, val token: String)

internal fun parseTorrentStreamTarget(target: String): TorrentStreamRoute? {
    val path = target.substringBefore('?')
    val prefix = "/stream/"
    if (!path.startsWith(prefix)) return null

    val segments = path.removePrefix(prefix).split('/')
    if (segments.size != 2) return null

    val infoHash = segments[0].lowercase()
    val token = segments[1]
    if (infoHash.length != 40 || infoHash.any { it !in "0123456789abcdef" }) return null
    if (token.length != 64 || token.any { it !in "0123456789abcdef" }) return null
    return TorrentStreamRoute(infoHash, token)
}

data class TorrentStreamStatus(
    val infoHash: String = "",
    val peerCount: Int = 0,
    val connectedPeers: Int = 0,
    val pieceLength: Int = 0,
    val targetFileName: String = "",
    val totalLength: Long = 0L,
    val message: String = "Idle"
)

/**
 * Local Loopback BitTorrent HTTP Streaming Proxy + BEP-15 UDP Tracker + BEP-3/BEP-9 Peer Wire Client.
 * Bridges infoHash / magnet streams into LibVLC via http://127.0.0.1:<port>/stream/<infoHash>.
 */
class TorrentStreamServer {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val random = SecureRandom()

    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private var boundPort: Int = 0

    private val peerId = ByteArray(20).also { arr ->
        "-AM0100-".toByteArray().copyInto(arr)
        val tail = ByteArray(12).also { random.nextBytes(it) }
        tail.copyInto(arr, 8)
    }

    private data class ActiveTorrentSession(
        val infoHashHex: String,
        val fileIdx: Int?,
        val sources: List<String>,
        val displayName: String,
        val streamToken: String,
        val peers: MutableSet<InetSocketAddress> = ConcurrentHashMap.newKeySet(),
        val pieceCache: ConcurrentHashMap<Int, ByteArray> = ConcurrentHashMap(),@Volatile var metadata: ParsedTorrentMeta? = null
    )

    private data class TorrentFileSlice(
        val path: String,
        val length: Long,
        val offset: Long
    )

    private data class ParsedTorrentMeta(
        val pieceLength: Int,
        val totalLength: Long,
        val files: List<TorrentFileSlice>,
        val selectedFile: TorrentFileSlice
    )

    private val sessions = ConcurrentHashMap<String, ActiveTorrentSession>()
    private val _status = MutableStateFlow(TorrentStreamStatus())
    val status: StateFlow<TorrentStreamStatus> = _status.asStateFlow()

    @Synchronized
    fun ensureStarted(): Int {
        if (serverSocket != null && serverSocket?.isClosed == false && boundPort > 0) {
            return boundPort
        }
        val ss = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        }
        serverSocket = ss
        boundPort = ss.localPort
        acceptJob = scope.launch {
            while (isActive && !ss.isClosed) {
                runCatching {
                    val client = ss.accept()
                    launch { handleHttpClient(client) }
                }
            }
        }
        return boundPort
    }

    fun prepareStreamUrl(
        infoHash: String,
        title: String,
        fileIdx: Int?,
        sources: List<String> = emptyList()
    ): String {
        val port = ensureStarted()
        val cleanHash = infoHash.trim().lowercase()
        val session = sessions.getOrPut(cleanHash) {
            ActiveTorrentSession(
                infoHashHex = cleanHash,
                fileIdx = fileIdx,
                sources = sources,
                displayName = title,
                streamToken = newStreamToken()
            )
        }
        _status.value = TorrentStreamStatus(
            infoHash = cleanHash,
            message = "Querying trackers & DHT peers for ${cleanHash.take(10)}..."
        )
        scope.launch {
            discoverPeersAndMetadata(session)
        }
        return "http://127.0.0.1:$port/stream/$cleanHash/${session.streamToken}"
    }

    fun buildMagnetUri(infoHash: String, title: String, sources: List<String> = emptyList()): String {
        val encDn = runCatching { URLEncoder.encode(title, "UTF-8").replace("+", "%20") }.getOrDefault(title)
        val trackers = (extractTrackers(sources) + DEFAULT_UDP_TRACKERS).distinct()
        val trParams = trackers.joinToString("") { tr ->
            val encTr = runCatching { URLEncoder.encode(tr, "UTF-8") }.getOrDefault(tr)
            "&tr=$encTr"
        }
        return "magnet:?xt=urn:btih:${infoHash.trim().lowercase()}&dn=$encDn$trParams"
    }

    private suspend fun handleHttpClient(socket: Socket) {
        socket.use { s ->
            s.soTimeout = 30_000
            val input = BufferedInputStream(s.getInputStream())
            val headerLines = mutableListOf<String>()
            val lineBuf = StringBuilder()
            while (true) {
                val b = input.read()
                if (b < 0) break
                val c = b.toChar()
                if (c == '\n') {
                    val line = lineBuf.toString().trimEnd('\r')
                    lineBuf.clear()
                    if (line.isEmpty()) break
                    headerLines += line
                } else {
                    lineBuf.append(c)
                }
            }
            val requestLine = headerLines.firstOrNull() ?: return
            val path = requestLine.split(" ").getOrNull(1) ?: return
            val out = BufferedOutputStream(s.getOutputStream())
            val route = parseTorrentStreamTarget(path)
            val session = route?.let { sessions[it.infoHash] }
            val validToken = route != null && session != null && MessageDigest.isEqual(
                route.token.toByteArray(Charsets.US_ASCII),
                session.streamToken.toByteArray(Charsets.US_ASCII)
            )
            if (!validToken || session == null) {
                out.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".toByteArray())
                out.flush()
                return
            }

            // Wait up to 12 seconds for tracker peers + BEP-9 metadata
            val meta = withTimeoutOrNull(12_000L) {
                while (session.metadata == null && isActive) {
                    delay(200)
                }
                session.metadata
            }
            if (meta == null) {
                out.write("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".toByteArray())
                out.flush()
                return
            }

            val fileLen = meta.selectedFile.length
            val rangeHeader = headerLines.firstOrNull { it.startsWith("Range:", ignoreCase = true) }
            val (startByte, endByte, isPartial) = parseRange(rangeHeader, fileLen)
            val contentLen = (endByte - startByte + 1L).coerceAtLeast(0L)

            val respHeaders = buildString {
                if (isPartial) {
                    append("HTTP/1.1 206 Partial Content\r\n")
                    append("Content-Range: bytes $startByte-$endByte/$fileLen\r\n")
                } else {
                    append("HTTP/1.1 200 OK\r\n")
                }
                append("Accept-Ranges: bytes\r\n")
                append("Content-Type: video/mp4\r\n")
                append("Content-Length: $contentLen\r\n")
                append("Connection: close\r\n\r\n")
            }
            out.write(respHeaders.toByteArray())
            out.flush()

            if (requestLine.startsWith("HEAD ", ignoreCase = true)) return

            var cursor = startByte
            val pieceLen = meta.pieceLength
            val fileBaseOffset = meta.selectedFile.offset
            while (cursor <= endByte) {
                val absOffset = fileBaseOffset + cursor
                val pieceIdx = (absOffset / pieceLen).toInt()
                val inPieceOffset = (absOffset % pieceLen).toInt()
                val pieceBytes = fetchPiece(session, meta, pieceIdx) ?: break
                val copyLen = min(
                    (endByte - cursor + 1L).toInt(),
                    (pieceBytes.size - inPieceOffset).coerceAtLeast(0)
                )
                if (copyLen <= 0) break
                out.write(pieceBytes, inPieceOffset, copyLen)
                out.flush()
                cursor += copyLen
            }
        }
    }

    private suspend fun discoverPeersAndMetadata(session: ActiveTorrentSession) {
        val trackers = (extractTrackers(session.sources) + DEFAULT_UDP_TRACKERS).distinct()
        val infoHashBytes = hexToBytes(session.infoHashHex)
        if (infoHashBytes.size != 20) return

        trackers.take(6).forEach { tr ->
            scope.launch {
                val found = runCatching {
                    when {
                        tr.startsWith("udp://", true) -> announceUdpTracker(tr, infoHashBytes)
                        tr.startsWith("http://", true) || tr.startsWith("https://", true) ->
                            announceHttpTracker(tr, infoHashBytes)
                        else -> emptyList()
                    }
                }.getOrDefault(emptyList())
                if (found.isNotEmpty()) {
                    session.peers.addAll(found)
                    _status.value = _status.value.copy(
                        peerCount = session.peers.size,
                        message = "Found ${session.peers.size} BitTorrent peers • Fetching metadata..."
                    )
                    if (session.metadata == null) {
                        tryFetchMetadataFromPeers(session, infoHashBytes)
                    }
                }
            }
        }
    }

    private fun tryFetchMetadataFromPeers(session: ActiveTorrentSession, infoHash: ByteArray) {
        for (addr in session.peers.take(10)) {
            if (session.metadata != null) return
            val fetched = runCatching {
                Socket().use { sock ->
                    sock.connect(addr, 3_500)
                    sock.soTimeout = 4_500
                    val dis = DataInputStream(BufferedInputStream(sock.getInputStream()))
                    val dos = DataOutputStream(BufferedOutputStream(sock.getOutputStream()))
                    if (!performBtHandshake(dis, dos, infoHash)) return@use null

                    // Send BEP 10 extended handshake requesting ut_metadata
                    val extPayload = "d1:md11:ut_metadatai1eee".toByteArray(Charsets.UTF_8)
                    writePeerMsg(dos, 20, byteArrayOf(0) + extPayload)

                    var peerUtMetaId = 0
                    var metaSize = 0
                    val piecesMap = mutableMapOf<Int, ByteArray>()
                    var expectedMetaPieces = 1

                    val deadline = System.currentTimeMillis() + 4_000L
                    while (System.currentTimeMillis() < deadline) {
                        val (msgId, body) = readPeerMsg(dis) ?: break
                        if (msgId == 20 && body.isNotEmpty()) {
                            val extId = body[0].toInt() and 0xFF
                            val payload = body.copyOfRange(1, body.size)
                            if (extId == 0) {
                                val text = String(payload, Charsets.ISO_8859_1)
                                peerUtMetaId = extractBencodeInt(text, "ut_metadata") ?: 0
                                metaSize = extractBencodeInt(text, "metadata_size") ?: 0
                                if (peerUtMetaId > 0 && metaSize > 0) {
                                    expectedMetaPieces = (metaSize + 16_383) / 16_384
                                    for (idx in 0 until min(expectedMetaPieces, 16)) {
                                        val req = "d8:msg_typei0e5:piecei${idx}ee".toByteArray()
                                        writePeerMsg(dos, 20, byteArrayOf(peerUtMetaId.toByte()) + req)
                                    }
                                }
                            } else {
                                val rawStr = String(payload, Charsets.ISO_8859_1)
                                val pieceIdx = extractBencodeInt(rawStr, "piece") ?: continue
                                val dictEnd = findBencodeEnd(payload)
                                if (dictEnd in 1 until payload.size) {
                                    piecesMap[pieceIdx] = payload.copyOfRange(dictEnd, payload.size)
                                    if (piecesMap.size >= expectedMetaPieces) {
                                        val fullMeta = ByteArray(piecesMap.entries.sortedBy { it.key }.sumOf { it.value.size })
                                        var pos = 0
                                        piecesMap.entries.sortedBy { it.key }.forEach { (_, chunk) ->
                                            chunk.copyInto(fullMeta, pos)
                                            pos += chunk.size
                                        }
                                        return@use parseTorrentInfoDict(fullMeta, session.fileIdx)
                                    }
                                }
                            }
                        }
                    }
                    null
                }
            }.getOrNull()
            if (fetched != null) {
                session.metadata = fetched
                _status.value = _status.value.copy(
                    connectedPeers = session.peers.size,
                    pieceLength = fetched.pieceLength,
                    targetFileName = fetched.selectedFile.path,
                    totalLength = fetched.selectedFile.length,
                    message = "Streaming ${fetched.selectedFile.path} (${session.peers.size} peers)"
                )
                return
            }
        }
    }

    private fun fetchPiece(
        session: ActiveTorrentSession,
        meta: ParsedTorrentMeta,
        pieceIndex: Int
    ): ByteArray? {
        session.pieceCache[pieceIndex]?.let { return it }
        val infoHash = hexToBytes(session.infoHashHex)
        val expectedPieceSize = min(
            meta.pieceLength.toLong(),
            meta.totalLength - pieceIndex.toLong() * meta.pieceLength
        ).toInt().coerceAtLeast(0)
        if (expectedPieceSize <= 0) return null

        for (addr in session.peers.take(8)) {
            val fetched = runCatching {
                Socket().use { sock ->
                    sock.connect(addr, 3_500)
                    sock.soTimeout = 5_000
                    val dis = DataInputStream(BufferedInputStream(sock.getInputStream()))
                    val dos = DataOutputStream(BufferedOutputStream(sock.getOutputStream()))
                    if (!performBtHandshake(dis, dos, infoHash)) return@use null
                    writePeerMsg(dos, 2, ByteArray(0)) // interested
                    val pieceOut = ByteArray(expectedPieceSize)
                    val receivedBlocks = mutableSetOf<Int>()
                    var blockOffset = 0
                    val blockSize = 16_384
                    var requestsSent = false

                    val deadline = System.currentTimeMillis() + 5_000L
                    while (System.currentTimeMillis() < deadline) {
                        if (!requestsSent) {
                            while (blockOffset < expectedPieceSize) {
                                val len = min(blockSize, expectedPieceSize - blockOffset)
                                val req = ByteBuffer.allocate(12)
                                    .putInt(pieceIndex)
                                    .putInt(blockOffset)
                                    .putInt(len)
                                    .array()
                                writePeerMsg(dos, 6, req)
                                blockOffset += len
                            }
                            requestsSent = true
                        }
                        val (msgId, body) = readPeerMsg(dis) ?: break
                        if (msgId == 7 && body.size > 8) {
                            val buf = ByteBuffer.wrap(body)
                            val idx = buf.int
                            val begin = buf.int
                            if (idx == pieceIndex && begin + (body.size - 8) <= expectedPieceSize) {
                                System.arraycopy(body, 8, pieceOut, begin, body.size - 8)
                                receivedBlocks += begin
                                val totalBlocks = (expectedPieceSize + blockSize - 1) / blockSize
                                if (receivedBlocks.size >= totalBlocks) {
                                    return@use pieceOut
                                }
                            }
                        }
                    }
                    null}
            }.getOrNull()
            if (fetched != null) {
                if (session.pieceCache.size > 24) {
                    session.pieceCache.keys.take(8).forEach { session.pieceCache.remove(it) }
                }
                session.pieceCache[pieceIndex] = fetched
                return fetched
            }
        }
        return null
    }

    private fun performBtHandshake(
        dis: DataInputStream,
        dos: DataOutputStream,
        infoHash: ByteArray
    ): Boolean {
        val reserved = ByteArray(8).apply { this[5] = 0x10 } // BEP 10 extension bit
        val hs = ByteBuffer.allocate(68).apply {
            put(19.toByte())
            put("BitTorrent protocol".toByteArray(Charsets.US_ASCII))
            put(reserved)
            put(infoHash)
            put(peerId)
        }.array()
        dos.write(hs)
        dos.flush()

        val resp = ByteArray(68)
        dis.readFully(resp)
        val pstrlen = resp[0].toInt() and 0xFF
        if (pstrlen != 19) return false
        for (i in 0 until 20) {
            if (resp[28 + i] != infoHash[i]) return false
        }
        return true
    }

    private fun writePeerMsg(dos: DataOutputStream, id: Int, payload: ByteArray) {
        dos.writeInt(1 + payload.size)
        dos.writeByte(id)
        if (payload.isNotEmpty()) dos.write(payload)
        dos.flush()
    }

    private fun readPeerMsg(dis: DataInputStream): Pair<Int, ByteArray>? {
        while (true) {
            val len = runCatching { dis.readInt() }.getOrNull() ?: return null
            if (len == 0) continue // keep-alive
            if (len < 0 || len > 2_097_152) return null
            val id = dis.readUnsignedByte()
            val body = ByteArray(len - 1)
            if (body.isNotEmpty()) dis.readFully(body)
            return id to body
        }
    }

    private fun announceUdpTracker(trackerUrl: String, infoHash: ByteArray): List<InetSocketAddress> {
        val noScheme = trackerUrl.removePrefix("udp://").substringBefore("/")
        val host = noScheme.substringBefore(":")
        val port = noScheme.substringAfter(":", "80").toIntOrNull() ?: 80
        val addr = InetAddress.getByName(host)

        return DatagramSocket().use { sock ->
            sock.soTimeout = 2_000
            val tx1 = random.nextInt()
            val connReq = ByteBuffer.allocate(16)
                .putLong(0x41727101980L)
                .putInt(0)
                .putInt(tx1)
                .array()
            sock.send(DatagramPacket(connReq, connReq.size, addr, port))

            val resp1Buf = ByteArray(32)
            val pkt1 = DatagramPacket(resp1Buf, resp1Buf.size)
            sock.receive(pkt1)
            if (pkt1.length < 16) return emptyList()
            val b1 = ByteBuffer.wrap(resp1Buf)
            val action1 = b1.int
            val rxTx1 = b1.int
            val connId = b1.long
            if (action1 != 0 || rxTx1 != tx1) return emptyList()

            val tx2 =random.nextInt()
            val annReq = ByteBuffer.allocate(98)
                .putLong(connId)
                .putInt(1)
                .putInt(tx2)
                .put(infoHash)
                .put(peerId)
                .putLong(0L)
                .putLong(100_000_000L)
                .putLong(0L)
                .putInt(2) // started
                .putInt(0)
                .putInt(random.nextInt())
                .putInt(30)
                .putShort(boundPort.toShort())
                .array()
            sock.send(DatagramPacket(annReq, annReq.size, addr, port))

            val resp2Buf = ByteArray(4096)
            val pkt2 = DatagramPacket(resp2Buf, resp2Buf.size)
            sock.receive(pkt2)
            if (pkt2.length < 20) return emptyList()
            val b2 = ByteBuffer.wrap(resp2Buf, 0, pkt2.length)
            val action2 = b2.int
            val rxTx2 = b2.int
            if (action2 != 1 || rxTx2 != tx2) return emptyList()
            b2.int // interval
            b2.int // leechers
            b2.int // seeders

            val peers = mutableListOf<InetSocketAddress>()
            while (b2.remaining() >= 6) {
                val ip = ByteArray(4).also { b2.get(it) }
                val p = b2.short.toInt() and 0xFFFF
                if (p > 0) peers += InetSocketAddress(InetAddress.getByAddress(ip), p)
            }
            peers
        }
    }

    private fun announceHttpTracker(trackerUrl: String, infoHash: ByteArray): List<InetSocketAddress> {
        val encHash = infoHash.joinToString("") { b -> "%%%02x".format(b) }
        val url = "$trackerUrl?info_hash=$encHash&peer_id=${String(peerId, Charsets.US_ASCII)}&port=$boundPort&compact=1&numwant=30"
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 2_000
            readTimeout = 2_500
        }
        return try {
            val bytes = conn.inputStream.use { it.readBytes() }
            val text = String(bytes, Charsets.ISO_8859_1)
            val idx = text.indexOf("5:peers")
            if (idx < 0) return emptyList()
            val after = text.substring(idx + 7)
            val colon = after.indexOf(':')
            if (colon <= 0) return emptyList()
            val byteLen = after.substring(0, colon).toIntOrNull() ?: return emptyList()
            val start = idx + 7 + colon + 1
            if (start + byteLen > bytes.size) return emptyList()
            val peers = mutableListOf<InetSocketAddress>()
            var pos = start
            while (pos + 6 <= start + byteLen) {
                val ip = bytes.copyOfRange(pos, pos + 4)
                val p = ((bytes[pos + 4].toInt() and 0xFF) shl 8) or (bytes[pos + 5].toInt() and 0xFF)
                if (p > 0) peers += InetSocketAddress(InetAddress.getByAddress(ip), p)
                pos += 6
            }
            peers
        } finally {
            conn.disconnect()
        }
    }

    private fun parseRange(header: String?, totalLen: Long): Triple<Long, Long, Boolean> {
        if (header.isNullOrBlank() || totalLen <= 0L) {
            return Triple(0L, (totalLen - 1L).coerceAtLeast(0L), false)
        }
        val spec = header.substringAfter("bytes=", "").trim()
        val start = spec.substringBefore("-").toLongOrNull() ?: 0L
        val end = spec.substringAfter("-").toLongOrNull()?.coerceAtMost(totalLen - 1L) ?: (totalLen - 1L)
        return Triple(start.coerceAtLeast(0L), end.coerceAtLeast(start), true)
    }

    private fun extractTrackers(sources: List<String>): List<String> =
        sources.mapNotNull { s ->
            when {
                s.startsWith("tracker:", true) -> s.removePrefix("tracker:")
                s.startsWith("udp://", true) || s.startsWith("http://", true) || s.startsWith("https://", true) -> s
                else -> null
            }
        }

    private fun parseTorrentInfoDict(raw: ByteArray, fileIdx: Int?): ParsedTorrentMeta? {
        val text = String(raw, Charsets.ISO_8859_1)
        val pieceLength = extractBencodeInt(text, "piece length") ?: 262_144
        val singleLength = extractBencodeIntLong(text, "length")
        val nameMatch = Regex("4:name(\\d+):").find(text)
        val rootName = nameMatch?.let { m ->
            val len = m.groupValues[1].toIntOrNull() ?: 0
            val start = m.range.last + 1
            if (start + len <= text.length) text.substring(start, start + len) else "video.mp4"
        } ?: "video.mp4"

        if (singleLength != null && !text.contains("5:filesl")) {
            val slice = TorrentFileSlice(rootName, singleLength, 0L)
            return ParsedTorrentMeta(pieceLength, singleLength, listOf(slice), slice)
        }

        val slices = mutableListOf<TorrentFileSlice>()
        var offset = 0L
        val lenMatches = Regex("6:lengthi(\\d+)e").findAll(text).toList()
        lenMatches.forEachIndexed { idx, m ->
            val l = m.groupValues[1].toLongOrNull() ?: 0L
            if (l > 0L) {
                slices += TorrentFileSlice("$rootName/file_$idx", l, offset)
                offset += l
            }
        }
        if (slices.isEmpty()) return null
        val chosen = if (fileIdx != null && fileIdx in slices.indices) {
            slices[fileIdx]
        } else {
            slices.maxByOrNull { it.length } ?: slices.first()
        }
        return ParsedTorrentMeta(pieceLength, offset, slices, chosen)
    }

    private fun extractBencodeInt(text: String, key: String): Int? =
        extractBencodeIntLong(text, key)?.toInt()

    private fun extractBencodeIntLong(text: String, key: String): Long? {
        val pattern = Regex("${key.length}:${Regex.escape(key)}i(-?\\d+)e")
        return pattern.find(text)?.groupValues?.get(1)?.toLongOrNull()
    }

    private fun findBencodeEnd(data: ByteArray): Int {
        var depth = 0
        var i = 0
        while (i < data.size) {
            when (data[i].toInt().toChar()) {
                'd', 'l' -> { depth++; i++ }
                'e' -> {
                    depth--
                    i++
                    if (depth == 0) return i
                }
                'i' -> {
                    i++
                    while (i < data.size && data[i].toInt().toChar() != 'e') i++
                    i++
                }
                in '0'..'9' -> {
                    var len = 0
                    while (i < data.size && data[i].toInt().toChar() in '0'..'9') {
                        len = len * 10 + (data[i].toInt().toChar() - '0')
                        i++
                    }
                    if (i < data.size && data[i].toInt().toChar() == ':') i++
                    i += len
                }
                else -> return -1
            }
        }
        return -1
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        if (clean.length % 2 != 0) return ByteArray(0)
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun newStreamToken(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return buildString(bytes.size * 2) {
            bytes.forEach { byte ->
                append(byte.toUByte().toString(16).padStart(2, '0'))
            }
        }
    }

    fun shutdown() {
        acceptJob?.cancel()
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    companion object {
        private const val TAG = "TorrentStreamServer"
        private val DEFAULT_UDP_TRACKERS = listOf(
            "udp://tracker.opentrackr.org:1337/announce",
            "udp://open.stealth.si:80/announce",
            "udp://tracker.torrent.eu.org:451/announce"
        )
    }
}
