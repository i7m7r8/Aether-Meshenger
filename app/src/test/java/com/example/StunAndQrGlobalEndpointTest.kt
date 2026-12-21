package com.example

import com.example.data.local.LocalIdentityEntity
import com.example.download.ChunkState
import com.example.download.DownloadStatus
import com.example.download.MultiChunkDownloadItem
import com.example.p2p.GlobalP2pTransport
import com.example.p2p.PeerEndpointCandidate
import com.example.p2p.QrContactCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class StunAndQrGlobalEndpointTest {

    private fun identity() = LocalIdentityEntity(
        id = 1,
        nodeId = "node99887766554433221100aabbccdd",
        onionAddress = "aetherglobaltestonionv3exampleaddress56chars1234567890.onion",
        displayName = "Global Peer",
        bio = "P2P",
        publicKeyHex = "04cafe1234",
        pqKemPublicKeyHex = "pq1234",
        fingerprint = "FP-9988-7766",
        listenPort = 42420,
        createdAt = 1_700_000_000_000L,
        publicBundle = "v2.testbundle"
    )

    @Test
    fun normalQrRoundTripsBothLanAndPublicStunEndpoint() {
        val me = identity()
        val uri = QrContactCodec.buildContactUri(
            identity = me,
            lanIp = "192.168.10.25",
            listenPort = 42420,
            realOnionAddress = me.onionAddress,
            paranoidQr = false,
            publicIp = "203.0.113.45",
            publicPort = 51820
        )

        val parsed = QrContactCodec.parseContactUri(uri)
        assertNotNull(parsed)
        parsed!!
        assertFalse(parsed.isParanoidQr)
        assertEquals("192.168.10.25", parsed.ipAddress)
        assertEquals(42420, parsed.port)
        assertEquals("203.0.113.45", parsed.publicIp)
        assertEquals(51820, parsed.publicPort)
    }

    @Test
    fun paranoidQrStripsPublicStunAndLanAddresses() {
        val me = identity()
        val uri = QrContactCodec.buildContactUri(
            identity = me,
            lanIp = "192.168.10.25",
            listenPort = 42420,
            realOnionAddress = me.onionAddress,
            paranoidQr = true,
            publicIp = "203.0.113.45",
            publicPort = 51820
        )

        assertFalse(uri.contains("192.168.10.25"))
        assertFalse(uri.contains("203.0.113.45"))
        val parsed = QrContactCodec.parseContactUri(uri)!!
        assertTrue(parsed.isParanoidQr)
        assertNull(parsed.ipAddress)
        assertNull(parsed.publicIp)
        assertEquals(0, parsed.publicPort)
    }

    @Test
    fun globalP2pTransportRegistersDhtPeersAndChunkProgressComputesAccurately() {
        val transport = GlobalP2pTransport()
        transport.registerPeerCandidate(
            PeerEndpointCandidate(
                nodeId = "remote1234",
                displayName = "Remote WAN Peer",
                lanIp = "192.168.1.5",
                lanPort = 42420,
                publicIp = "198.51.100.12",
                publicPort = 42420,
                onionAddress = null,
                publicKeyHex = "pk123"
            )
        )
        assertEquals(1, transport.info.value.dhtPeerCount)
        assertEquals("198.51.100.12", transport.dhtPeers["remote1234"]?.publicIp)

        val chunk = ChunkState(index = 0, startByte = 0L, endByte = 999L, downloadedBytes = 500L)
        assertEquals(1000L, chunk.totalBytes)
        assertEquals(0.5f, chunk.progress, 0.001f)

        val dl = MultiChunkDownloadItem(
            id = "dl1",
            title = "movie.mp4",
            url = "https://example.com/movie.mp4",
            localFilePath = "/tmp/movie.mp4",
            totalBytes = 2000L,
            downloadedBytes = 1000L,
            status = DownloadStatus.DOWNLOADING,
            chunks = listOf(chunk)
        )
        assertEquals(0.5f, dl.progress, 0.001f)
    }

    private fun stunResponse(
        txId: ByteArray,
        attributes: List<Pair<Int, ByteArray>>,
        msgType: Int = 0x0101,
        magic: Int = 0x2112A442
    ): ByteArray {
        val attrBytes = attributes.fold(ByteArray(0)) { acc, (type, value) ->
            val padded = ByteBuffer.allocate(4 + ((value.size + 3) and 0xFFFC))
                .putShort(type.toShort())
                .putShort(value.size.toShort())
                .put(value)
                .array()
            acc + padded
        }
        return ByteBuffer.allocate(20 + attrBytes.size)
            .putShort(msgType.toShort())
            .putShort(attrBytes.size.toShort())
            .putInt(magic)
            .put(txId)
            .put(attrBytes)
            .array()
    }

    private fun mappedAttrValue(ip: String, port: Int, xor: Boolean): ByteArray {
        val cookie = ByteBuffer.allocate(4).putInt(0x2112A442).array()
        val ipBytes = ip.split(".").map { it.toInt().toByte() }.toByteArray()
        val wirePort = if (xor) port xor 0x2112 else port
        val wireIp = if (xor) {
            ByteArray(4) { i -> (ipBytes[i].toInt() xor cookie[i].toInt()).toByte() }
        } else {
            ipBytes
        }
        return ByteBuffer.allocate(8)
            .put(0.toByte())
            .put(0x01.toByte())
            .putShort(wirePort.toShort())
            .put(wireIp)
            .array()
    }

    @Test
    fun stunBindingRequestAndXorMappedResponseParse() {
        val txId = ByteArray(12) { (it + 1).toByte() }
        val request = GlobalP2pTransport.buildStunBindingRequest(txId)
        assertEquals(20, request.size)
        assertEquals(0x0001, ByteBuffer.wrap(request).short.toInt() and 0xFFFF)
        // A request is not a response.
        assertNull(GlobalP2pTransport.parseStunBindingResponse(request))

        val response = stunResponse(
            txId,
            listOf(0x0020 to mappedAttrValue("203.0.113.45", 51820, xor = true))
        )
        val parsed = GlobalP2pTransport.parseStunBindingResponse(response)
        assertNotNull(parsed)
        assertEquals("203.0.113.45", parsed!!.ip)
        assertEquals(51820, parsed.port)
        assertTrue(parsed.xorMapped)
        assertEquals(txId.joinToString("") { "%02x".format(it) }, parsed.transactionIdHex)
    }

    @Test
    fun stunParserFallsBackToMappedAndPrefersXorMapped() {
        val txId = ByteArray(12) { 0x2A }
        val plainOnly = stunResponse(
            txId,
            listOf(0x0001 to mappedAttrValue("198.51.100.12", 42420, xor = false))
        )
        val plain = GlobalP2pTransport.parseStunBindingResponse(plainOnly)
        assertEquals("198.51.100.12", plain?.ip)
        assertEquals(42420, plain?.port)
        assertFalse(plain!!.xorMapped)

        val both = stunResponse(
            txId,
            listOf(
                0x0001 to mappedAttrValue("198.51.100.12", 42420, xor = false),
                0x0020 to mappedAttrValue("203.0.113.45", 51820, xor = true)
            )
        )
        val preferred = GlobalP2pTransport.parseStunBindingResponse(both)
        assertEquals("203.0.113.45", preferred?.ip)
        assertTrue(preferred!!.xorMapped)

        // Wrong magic cookie, wrong type, and truncation are all rejected.
        val badMagic = stunResponse(
            txId,
            listOf(0x0020 to mappedAttrValue("203.0.113.45", 51820, xor = true)),
            magic = 0x12345678
        )
        assertNull(GlobalP2pTransport.parseStunBindingResponse(badMagic))
        assertNull(GlobalP2pTransport.parseStunBindingResponse(both, length = 10))
        assertNull(GlobalP2pTransport.parseStunBindingResponse(ByteArray(0)))
    }

    @Test
    fun dhtSyncGossipCarriesNodeIdAndEndpointOnly() {
        val reachablePeer = PeerEndpointCandidate(
            nodeId = "peer_alpha_123",
            displayName = "Alice Secret Name",
            lanIp = "192.168.1.5",
            lanPort = 42420,
            publicIp = "198.51.100.12",
            publicPort = 51820,
            onionAddress = "aliceonion.onion",
            publicKeyHex = "04deadbeefcafe1234567890",
            reachable = true
        )
        val frame = GlobalP2pTransport.buildDhtSyncFrame("me_node", listOf(reachablePeer))
        assertNotNull(frame)
        assertTrue(frame!!.contains("peer_alpha_123"))
        assertTrue(frame.contains("198.51.100.12"))
        assertTrue(frame.contains("51820"))
        assertFalse(frame.contains("Alice"))
        assertFalse(frame.contains("04deadbeef"))
        assertFalse(frame.contains("aliceonion"))
        assertFalse(frame.contains("192.168"))

        // Unverified + unreachable hints are not amplified through gossip.
        val hintOnly = reachablePeer.copy(reachable = false, verified = false)
        assertNull(GlobalP2pTransport.buildDhtSyncFrame("me_node", listOf(hintOnly)))

        // Incoming gossip from an older/hostile peer is stripped the same way.
        val hostile = "DHT_SYNC|sender1|peer_alpha_123,Alice,198.51.100.12,51820,04deadbeef;" +
            "bad row;peer_beta,Bob,evil.onion,42420,key"
        val sanitized = GlobalP2pTransport.sanitizeDhtSyncFrame(hostile)
        assertEquals("DHT_SYNC|sender1|peer_alpha_123,,198.51.100.12,51820,", sanitized)
        assertNull(GlobalP2pTransport.sanitizeDhtSyncFrame("DHT_SYNC|sender1|garbage"))
        assertNull(GlobalP2pTransport.sanitizeDhtSyncFrame("HELLO|peer"))
    }

    @Test
    fun punchFramesRoundTripAndRejectGarbage() {
        val frame = GlobalP2pTransport.buildPunchFrame("node_me_123", 42420, "203.0.113.45", 51820)
        val parsed = GlobalP2pTransport.parsePunchFrame(frame)
        assertNotNull(parsed)
        assertEquals("node_me_123", parsed!!.nodeId)
        assertEquals(42420, parsed.listenPort)
        assertEquals("203.0.113.45", parsed.publicIp)
        assertEquals(51820, parsed.publicPort)
        assertFalse(parsed.isAck)

        val ack = GlobalP2pTransport.parsePunchFrame(
            GlobalP2pTransport.buildPunchAckFrame("node_me_123", 42420)
        )
        assertTrue(ack!!.isAck)
        assertEquals("node_me_123", ack.nodeId)

        assertNull(GlobalP2pTransport.parsePunchFrame("PUNCH||42420"))
        assertNull(GlobalP2pTransport.parsePunchFrame("PUNCH|node|notaport"))
        assertNull(GlobalP2pTransport.parsePunchFrame("HELLO|node|42420"))
    }

    @Test
    fun candidateMergeProtectsVerifiedIdentityFromUnverifiedHints() {
        val transport = GlobalP2pTransport()
        try {
            // Network-learned candidates start unverified and unreachable.
            val hint = PeerEndpointCandidate(
                nodeId = "peer_gamma_123",
                displayName = "Mesh Node peer_g",
                lanIp = null,
                lanPort = 0,
                publicIp = "198.51.100.20",
                publicPort = 42420,
                onionAddress = null,
                publicKeyHex = "peer_gamma_123"
            )
            assertFalse(hint.verified)
            assertFalse(hint.reachable)
            transport.registerPeerCandidate(hint)

            transport.registerPeerCandidate(
                hint.copy(
                    displayName = "Gamma",
                    onionAddress = "gammaonion.onion",
                    publicKeyHex = "04abcdef1234567890abcdef",
                    verified = true,
                    reachable = true,
                    lastPunchAckMs = 1234L
                )
            )
            var merged = transport.dhtPeers["peer_gamma_123"]!!
            assertTrue(merged.verified)
            assertTrue(merged.reachable)
            assertEquals(1234L, merged.lastPunchAckMs)
            assertEquals("04abcdef1234567890abcdef", merged.publicKeyHex)

            // v1.1.7 intentional change: the existing public pair here
            // is the poison shape (public IP + listen port), so an
            // unverified hint MAY correct the endpoint — that lock-in
            // was the same-WiFi delivery root cause. Verified identity
            // material (name/onion/key) is still never replaced.
            transport.registerPeerCandidate(
                hint.copy(
                    displayName = "Mallory",
                    publicIp = "203.0.113.99",
                    publicPort = 9999,
                    onionAddress = "mallory.onion",
                    publicKeyHex = "04mallorykey1234567890ab"
                )
            )
            merged = transport.dhtPeers["peer_gamma_123"]!!
            assertEquals("203.0.113.99", merged.publicIp)
            assertEquals(9999, merged.publicPort)
            assertEquals("Gamma", merged.displayName)
            assertEquals("gammaonion.onion", merged.onionAddress)
            assertEquals("04abcdef1234567890abcdef", merged.publicKeyHex)
            assertTrue(merged.verified)
        } finally {
            transport.shutdown()
        }
    }
}
