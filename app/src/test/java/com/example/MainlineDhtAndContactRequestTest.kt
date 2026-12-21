package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.crypto.QuantumCryptoEngine
import com.example.data.local.AppDatabase
import com.example.data.local.ContactRequestDirection
import com.example.data.local.ContactRequestEntity
import com.example.data.local.ContactRequestStatus
import com.example.p2p.BencodeCodec
import com.example.p2p.BencodeValue
import com.example.p2p.DhtNodeEntry
import com.example.p2p.DhtPeerStore
import com.example.p2p.DhtWriteToken
import com.example.p2p.MainlineDhtClient
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class MainlineDhtAndContactRequestTest {

    @Test
    fun bencodeCodecPreservesBinaryBytesAndNestedStructures() {
        val binaryId = ByteArray(20) { idx -> (0xF0 - idx * 3).toByte() }
        val orig = BencodeCodec.dictOf(
            "t" to BencodeCodec.bytes(byteArrayOf(0x00, 0xFF.toByte())),
            "y" to BencodeCodec.str("q"),
            "q" to BencodeCodec.str("find_node"),
            "a" to BencodeCodec.dictOf(
                "id" to BencodeCodec.bytes(binaryId),
                "implied_port" to BencodeValue.BInt(1L),
                "nodes" to BencodeValue.BList(listOf(BencodeCodec.str("router1"), BencodeValue.BInt(6881L)))
            )
        )

        val encoded = BencodeCodec.encode(orig)
        val decoded = BencodeCodec.decode(encoded) as? BencodeValue.BDict
        assertNotNull(decoded)
        assertEquals("q", (decoded!!.entries["y"] as BencodeValue.BBytes).utf8)
        assertArrayEquals(
            byteArrayOf(0x00, 0xFF.toByte()),
            (decoded.entries["t"] as BencodeValue.BBytes).bytes
        )
        val aDict = decoded.entries["a"] as BencodeValue.BDict
        assertArrayEquals(binaryId, (aDict.entries["id"] as BencodeValue.BBytes).bytes)
        assertEquals(1L, (aDict.entries["implied_port"] as BencodeValue.BInt).value)
    }

    @Test
    fun mainlineDhtCompactNodesAndValuesDecodeCorrectly() {
        val n1 = DhtNodeEntry(ByteArray(20) { 1 }, "91.121.59.10", 6881)
        val n2 = DhtNodeEntry(ByteArray(20) { 2 }, "82.221.103.244", 25401)
        val compact = MainlineDhtClient.encodeCompactNodes(listOf(n1, n2))
        val parsed = MainlineDhtClient.decodeCompactNodes(compact)

        assertEquals(2, parsed.size)
        assertEquals("91.121.59.10", parsed[0].ip)
        assertEquals(6881, parsed[0].port)
        assertEquals("82.221.103.244", parsed[1].ip)
        assertEquals(25401, parsed[1].port)

        // Test compact peer value (4-byte IPv4 + 2-byte big-endian port 42420 = 0xA5B4)
        val compactPeer = byteArrayOf(203.toByte(), 0, 113, 42, 0xA5.toByte(), 0xB4.toByte())
        val rDict = BencodeCodec.dictOf(
            "values" to BencodeValue.BList(listOf(BencodeCodec.bytes(compactPeer)))
        )
        val peers = MainlineDhtClient.extractCompactValues(rDict)
        assertEquals(1, peers.size)
        assertEquals("203.0.113.42", peers[0].address.hostAddress)
        assertEquals(42420, peers[0].port)

        // Deterministic Peer InfoHash
        assertArrayEquals(
            MainlineDhtClient.derivePeerInfoHash("alice_node_40"),
            MainlineDhtClient.derivePeerInfoHash(" alice_node_40 ")
        )
    }

    @Test
    fun roomContactRequestDaoHandlesIncomingAcceptAndDeclineLifecycle() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(ctx, AppDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val dao = db.contactRequestDao()
            val req = ContactRequestEntity(
                requestId = "req_01",
                peerNodeId = "peer_9876543210",
                displayName = "Alice P2P",
                bio = "BEP-5 DHT Node",
                ipAddress = "198.51.100.7",
                port = 42420,
                publicIp = "198.51.100.7",
                publicPort = 42420,
                onionAddress = "alice123456.onion",
                publicKeyHex = "abcdef1234567890",
                direction = ContactRequestDirection.INCOMING,
                status = ContactRequestStatus.PENDING,
                createdAt = 1000L,
                updatedAt = 1000L
            )
            dao.upsertRequest(req)

            val loaded = dao.getRequestByPeer("peer_9876543210")
            assertNotNull(loaded)
            assertEquals(ContactRequestStatus.PENDING, loaded!!.status)

            dao.updateStatusForPeer("peer_9876543210", ContactRequestStatus.ACCEPTED, 2000L)
            assertEquals(ContactRequestStatus.ACCEPTED, dao.getRequestById("req_01")?.status)

            dao.deleteRequest("req_01")
            assertNull(dao.getRequestById("req_01"))
        } finally {
            db.close()
        }
    }

    @Test
    fun blockchainChainVerificationDetectsTampering() {
        val nodeId = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"
        fun blockHash(index: Long, prev: String, ts: Long, content: String) =
            QuantumCryptoEngine.computeBlockHash(
                index, prev, nodeId, ts,
                QuantumCryptoEngine.sha256Hex("$nodeId|$ts|$content")
            )
        val h1 = blockHash(1L, QuantumCryptoEngine.GENESIS_PREV_HASH, 1000L, "Genesis peer hello")
        val h2 = blockHash(2L, h1, 2000L, "Follow-up encrypted packet")
        val valid = QuantumCryptoEngine.verifyConversationChain(
            listOf(
                QuantumCryptoEngine.BlockCheckInput(1L, QuantumCryptoEngine.GENESIS_PREV_HASH, h1, nodeId, 1000L, "Genesis peer hello"),
                QuantumCryptoEngine.BlockCheckInput(2L, h1, h2, nodeId, 2000L, "Follow-up encrypted packet")
            )
        )
        assertTrue(valid.isIntact)
        assertEquals(2, valid.verifiedBlocks)
        val tampered = QuantumCryptoEngine.verifyConversationChain(
            listOf(
                QuantumCryptoEngine.BlockCheckInput(1L, QuantumCryptoEngine.GENESIS_PREV_HASH, h1, nodeId, 1000L, "Altered message"),
                QuantumCryptoEngine.BlockCheckInput(2L, h1, h2, nodeId, 2000L, "Follow-up encrypted packet")
            )
        )
        assertFalse(tampered.isIntact)
        assertEquals(1, tampered.brokenAtBlockIndex)
    }

    @Test
    fun bencodeRoundTripsAllByteValuesAndRejectsMalformedInput() {
        val allBytes = ByteArray(256) { it.toByte() }
        val orig = BencodeCodec.dictOf(
            "bin" to BencodeCodec.bytes(allBytes),
            "neg" to BencodeValue.BInt(-42L),
            "emptyList" to BencodeValue.BList(emptyList()),
            "emptyDict" to BencodeValue.BDict(emptyMap()),
            "emptyBytes" to BencodeCodec.bytes(ByteArray(0))
        )
        val decoded = BencodeCodec.decode(BencodeCodec.encode(orig)) as BencodeValue.BDict
        assertArrayEquals(allBytes, (decoded.entries["bin"] as BencodeValue.BBytes).bytes)
        assertEquals(-42L, (decoded.entries["neg"] as BencodeValue.BInt).value)
        assertEquals(0, (decoded.entries["emptyList"] as BencodeValue.BList).items.size)
        assertEquals(0, (decoded.entries["emptyDict"] as BencodeValue.BDict).entries.size)
        assertEquals(0, (decoded.entries["emptyBytes"] as BencodeValue.BBytes).bytes.size)

        // Truncated, trailing garbage, absurd length, and stack-bomb nesting.
        assertNull(BencodeCodec.decode("d1:ai1e".toByteArray(Charsets.US_ASCII)))
        assertNull(BencodeCodec.decode("i1eXYZ".toByteArray(Charsets.US_ASCII)))
        assertNull(BencodeCodec.decode("999999999:a".toByteArray(Charsets.US_ASCII)))
        val deep = ("l".repeat(64) + "e".repeat(64)).toByteArray(Charsets.US_ASCII)
        assertNull(BencodeCodec.decode(deep))
        assertNull(BencodeCodec.decode(ByteArray(0)))
    }

    @Test
    fun xorDistanceOrderingIsClosestFirst() {
        val target = ByteArray(20)
        fun node(firstByte: Int, ip: String) =
            DhtNodeEntry(ByteArray(20).also { it[0] = firstByte.toByte() }, ip, 6881)
        val far = node(0x80, "8.8.8.8")
        val near = node(0x01, "8.8.4.4")
        val mid = node(0x02, "1.1.1.1")

        assertTrue(MainlineDhtClient.compareXorDistance(near.nodeId, far.nodeId, target) < 0)
        assertTrue(MainlineDhtClient.compareXorDistance(far.nodeId, near.nodeId, target) > 0)
        assertEquals(0, MainlineDhtClient.compareXorDistance(near.nodeId, near.nodeId, target))

        val sorted = MainlineDhtClient.sortByXorDistance(listOf(far, near, mid), target)
        assertEquals(listOf(near.key, mid.key, far.key), sorted.map { it.key })

        val unqueried = MainlineDhtClient.closestUnqueried(
            listOf(far, near, mid), setOf(near.key), target, count = 1
        )
        assertEquals(listOf(mid.key), unqueried.map { it.key })
    }

    @Test
    fun compactPeerCodecAndPublicIpFilter() {
        val endpoint = InetSocketAddress(InetAddress.getByName("203.0.113.42"), 42420)
        val compact = MainlineDhtClient.encodeCompactPeer(endpoint)
        assertEquals(6, compact.size)
        val decoded = MainlineDhtClient.decodeCompactPeer(compact)
        assertEquals("203.0.113.42", decoded?.address?.hostAddress)
        assertEquals(42420, decoded?.port)
        assertNull(MainlineDhtClient.decodeCompactPeer(ByteArray(5)))
        assertNull(MainlineDhtClient.decodeCompactPeer(byteArrayOf(1, 2, 3, 4, 0, 0)))

        assertTrue(MainlineDhtClient.isPublicIpv4("8.8.8.8"))
        assertTrue(MainlineDhtClient.isPublicIpv4("172.32.0.5"))
        assertFalse(MainlineDhtClient.isPublicIpv4("192.168.1.1"))
        assertFalse(MainlineDhtClient.isPublicIpv4("10.0.0.9"))
        assertFalse(MainlineDhtClient.isPublicIpv4("127.0.0.1"))
        assertFalse(MainlineDhtClient.isPublicIpv4("100.64.1.1"))
        assertFalse(MainlineDhtClient.isPublicIpv4("169.254.1.1"))
        assertFalse(MainlineDhtClient.isPublicIpv4("224.0.0.1"))
        assertFalse(MainlineDhtClient.isPublicIpv4("not-an-ip"))
    }

    @Test
    fun writeTokenValidatesCurrentAndPreviousWindowOnly() {
        val tokens = DhtWriteToken(ByteArray(32) { it.toByte() })
        val issuedAt = DhtWriteToken.WINDOW_MS * 10 + 1_000L
        val token = tokens.issue("203.0.113.9", issuedAt)

        assertTrue(tokens.validate("203.0.113.9", token, issuedAt))
        // Next window: token is now in the previous window, still valid.
        assertTrue(tokens.validate("203.0.113.9", token, issuedAt + DhtWriteToken.WINDOW_MS))
        // Two windows later it has expired.
        assertFalse(tokens.validate("203.0.113.9", token, issuedAt + 2 * DhtWriteToken.WINDOW_MS))
        // Bound to the issuing IP and unforgeable without the secret.
        assertFalse(tokens.validate("198.51.100.7", token, issuedAt))
        val tampered = token.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        assertFalse(tokens.validate("203.0.113.9", tampered, issuedAt))
        assertFalse(tokens.validate("203.0.113.9", null, issuedAt))
        assertFalse(tokens.validate("203.0.113.9", ByteArray(0), issuedAt))
    }

    @Test
    fun peerStoreExpiresCapsAndRefreshes() {
        val infoHash = ByteArray(20) { 7 }
        val otherHash = ByteArray(20) { 9 }
        fun endpoint(port: Int) = InetSocketAddress(InetAddress.getByName("203.0.113.1"), port)

        val store = DhtPeerStore(maxPerInfoHash = 3, maxInfoHashes = 2, ttlMs = 1_000L)
        store.put(infoHash, endpoint(1001), nowMs = 10_000L)
        assertEquals(1, store.get(infoHash, nowMs = 10_999L).size)
        assertEquals(0, store.get(infoHash, nowMs = 11_001L).size)

        // Refresh extends expiry.
        store.put(infoHash, endpoint(1001), nowMs = 20_000L)
        store.put(infoHash, endpoint(1001), nowMs = 20_900L)
        assertEquals(1, store.get(infoHash, nowMs = 21_500L).size)

        // Cap evicts the oldest announce first.
        store.put(infoHash, endpoint(1002), nowMs = 21_600L)
        store.put(infoHash, endpoint(1003), nowMs = 21_700L)
        store.put(infoHash, endpoint(1004), nowMs = 21_800L)
        val live = store.get(infoHash, nowMs = 21_800L).map { it.port }
        assertEquals(3, live.size)
        assertFalse(live.contains(1001))
        assertTrue(live.containsAll(listOf(1002, 1003, 1004)))

        // Infohashes are independent.
        assertEquals(0, store.get(otherHash, nowMs = 21_800L).size)
        store.put(otherHash, endpoint(2001), nowMs = 21_800L)
        assertEquals(1, store.get(otherHash, nowMs = 21_800L).size)
        assertEquals(2, store.infoHashCount(nowMs = 21_800L))
    }

    @Test
    fun responderStoresAnnounceAndServesValuesOnlyWithValidToken() {
        val client = MainlineDhtClient()
        val infoHash = MainlineDhtClient.derivePeerInfoHash("alice_node_40")
        val senderIp = "203.0.113.9"
        val senderPort = 42420
        val querierId = ByteArray(20) { 3 }

        fun query(method: String, args: Map<String, BencodeValue>): BencodeValue.BDict {
            val root = BencodeCodec.dictOf(
                "t" to BencodeCodec.bytes(byteArrayOf(1, 2, 3, 4)),
                "y" to BencodeCodec.str("q"),
                "q" to BencodeCodec.str(method),
                "a" to BencodeValue.BDict(args)
            )
            val responseBytes = client.handleDhtQuery(root, senderIp, senderPort)
            assertNotNull(responseBytes)
            return BencodeCodec.decode(responseBytes!!) as BencodeValue.BDict
        }

        // get_peers before any announce: token + closest nodes, no values.
        val first = query(
            "get_peers",
            mapOf(
                "id" to BencodeCodec.bytes(querierId),
                "info_hash" to BencodeCodec.bytes(infoHash)
            )
        )
        assertEquals("r", (first.entries["y"] as BencodeValue.BBytes).utf8)
        val firstR = first.entries["r"] as BencodeValue.BDict
        val token = (firstR.entries["token"] as BencodeValue.BBytes).bytes
        assertTrue(token.isNotEmpty())
        assertNull(firstR.entries["values"])

        // announce_peer with a forged token is refused and stores nothing.
        val forged = query(
            "announce_peer",
            mapOf(
                "id" to BencodeCodec.bytes(querierId),
                "implied_port" to BencodeValue.BInt(1L),
                "info_hash" to BencodeCodec.bytes(infoHash),
                "port" to BencodeValue.BInt(senderPort.toLong()),
                "token" to BencodeCodec.bytes(byteArrayOf(9, 9, 9))
            )
        )
        assertEquals("e", (forged.entries["y"] as BencodeValue.BBytes).utf8)

        // announce_peer with the issued token is stored (implied source port).
        val announced = query(
            "announce_peer",
            mapOf(
                "id" to BencodeCodec.bytes(querierId),
                "implied_port" to BencodeValue.BInt(1L),
                "info_hash" to BencodeCodec.bytes(infoHash),
                "port" to BencodeValue.BInt(senderPort.toLong()),
                "token" to BencodeCodec.bytes(token)
            )
        )
        assertEquals("r", (announced.entries["y"] as BencodeValue.BBytes).utf8)

        // get_peers now returns the announced endpoint as a compact value.
        val second = query(
            "get_peers",
            mapOf(
                "id" to BencodeCodec.bytes(querierId),
                "info_hash" to BencodeCodec.bytes(infoHash)
            )
        )
        val secondR = second.entries["r"] as BencodeValue.BDict
        val values = MainlineDhtClient.extractCompactValues(secondR)
        assertEquals(1, values.size)
        assertEquals(senderIp, values[0].address.hostAddress)
        assertEquals(senderPort, values[0].port)

        // Unknown methods get a BEP-5 error, not silence or a fake success.
        val unknown = query("sample_infohashes", mapOf("id" to BencodeCodec.bytes(querierId)))
        assertEquals("e", (unknown.entries["y"] as BencodeValue.BBytes).utf8)
        client.shutdown()
    }

    @Test
    fun paranoidModeConsumesDhtPacketsWithoutReplying() {
        val client = MainlineDhtClient()
        client.configure(localNodeId = "node_paranoid", socketProvider = { null }, isClearnetEnabled = false)
        assertFalse(client.isClearnetEnabled())
        val ping = BencodeCodec.encode(
            BencodeCodec.dictOf(
                "t" to BencodeCodec.bytes(byteArrayOf(1, 2, 3, 4)),
                "y" to BencodeCodec.str("q"),
                "q" to BencodeCodec.str("ping"),
                "a" to BencodeCodec.dictOf("id" to BencodeCodec.bytes(ByteArray(20) { 5 }))
            )
        )
        // Consumed (true) so the transport does not forward it as a text
        // frame, but with no socket and clearnet off nothing is answered and
        // the querier is not learned into the routing table.
        assertTrue(client.onIncomingUdpPacket(ping, ping.size, "203.0.113.9", 6881))
        assertEquals(0, client.routingTableSnapshot().size)
        // Non-DHT payloads are not consumed.
        val text = "HELLO|peer".toByteArray(Charsets.UTF_8)
        assertFalse(client.onIncomingUdpPacket(text, text.size, "203.0.113.9", 42420))
        client.shutdown()
    }
}
