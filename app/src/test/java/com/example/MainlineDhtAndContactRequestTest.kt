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
import com.example.p2p.MainlineDhtClient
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
        val id = QuantumCryptoEngine.generateNodeIdentity()
        val (key, fp) = QuantumCryptoEngine.deriveHybridSessionKey(id.publicKeyHex, id.publicKeyHex)
        val b1 = QuantumCryptoEngine.sealBlockchainMessage(
            blockIndex = 1L,
            prevBlockHash = QuantumCryptoEngine.GENESIS_PREV_HASH,
            senderNodeId = id.nodeId,
            plaintext = "Genesis peer hello",
            timestamp = 1000L,
            sessionKey = key,
            pqFingerprint = fp
        )
        val b2 = QuantumCryptoEngine.sealBlockchainMessage(
            blockIndex = 2L,
            prevBlockHash = b1.blockHash,
            senderNodeId = id.nodeId,
            plaintext = "Follow-up encrypted packet",
            timestamp = 2000L,
            sessionKey = key,
            pqFingerprint = fp
        )

        val valid = QuantumCryptoEngine.verifyConversationChain(
            listOf(
                QuantumCryptoEngine.BlockCheckInput(1L, QuantumCryptoEngine.GENESIS_PREV_HASH, b1.blockHash, id.nodeId, 1000L, "Genesis peer hello"),
                QuantumCryptoEngine.BlockCheckInput(2L, b1.blockHash, b2.blockHash, id.nodeId, 2000L, "Follow-up encrypted packet")
            )
        )
        assertTrue(valid.isIntact)
        assertEquals(2, valid.verifiedBlocks)

        val tampered = QuantumCryptoEngine.verifyConversationChain(
            listOf(
                QuantumCryptoEngine.BlockCheckInput(1L, QuantumCryptoEngine.GENESIS_PREV_HASH, b1.blockHash, id.nodeId, 1000L, "Altered message"),
                QuantumCryptoEngine.BlockCheckInput(2L, b1.blockHash, b2.blockHash, id.nodeId, 2000L, "Follow-up encrypted packet")
            )
        )
        assertFalse(tampered.isIntact)
        assertEquals(1, tampered.brokenAtBlockIndex)
    }
}
