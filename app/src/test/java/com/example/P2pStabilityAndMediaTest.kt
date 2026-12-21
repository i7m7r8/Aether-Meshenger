package com.example

import com.example.crypto.IdentityCrypto
import com.example.crypto.QuantumCryptoEngine
import com.example.crypto.SecureSessionManager
import com.example.data.local.MessageType
import com.example.p2p.GlobalP2pTransport
import com.example.p2p.PeerEndpointCandidate
import com.example.p2p.TorrentStreamServer
import com.example.p2p.parseTorrentStreamTarget
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class P2pStabilityAndMediaTest {

    @Test
    fun encryptedMediaEnvelopeRoundTripPreservesVideoImageAndVoiceBytes() {
        val alice = IdentityCrypto.generate()
        val bob = IdentityCrypto.generate()
        val aliceId = IdentityCrypto.nodeIdFor(alice.ed25519Public)
        val bobId = IdentityCrypto.nodeIdFor(bob.ed25519Public)
        val aliceSessions = SecureSessionManager(alice, aliceId)
        val bobSessions = SecureSessionManager(bob, bobId)

        val sampleBytes = ByteArray(1024) { idx -> (idx * 7).toByte() }
        val envelopeJson = JSONObject().apply {
            put("mediaType", MessageType.VIDEO.name)
            put("fileName", "clip.mp4")
            put("caption", "Video")
            put("cid", "cid_test_123")
            put("totalSize", sampleBytes.size.toLong())
            put("voiceSec", 0)
            put("dataB64", QuantumCryptoEngine.encodeBase64(sampleBytes))
        }.toString()

        val encrypted = aliceSessions.encrypt(
            bobId, bob.publicBundle(), envelopeJson.toByteArray(Charsets.UTF_8)
        )
        val decryptedStr = String(
            bobSessions.decrypt(aliceId, alice.publicBundle(), encrypted),
            Charsets.UTF_8
        )
        val parsed = JSONObject(decryptedStr)
        assertEquals("VIDEO", parsed.getString("mediaType"))
        assertEquals("clip.mp4", parsed.getString("fileName"))
        val decodedBytes = QuantumCryptoEngine.decodeBase64(parsed.getString("dataB64"))
        assertArrayEquals(sampleBytes, decodedBytes)
    }

    @Test
    fun torrentStreamServerBuildsValidMagnetWithTrackers() {
        val server = TorrentStreamServer()
        val hash = "0123456789ABCDEF0123456789ABCDEF01234567"
        val magnet = server.buildMagnetUri(
            infoHash = hash,
            title = "Big Buck Bunny",
            sources = listOf("tracker:udp://custom.tracker.org:6969/announce")
        )
        assertTrue(magnet.startsWith("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"))
        assertTrue(magnet.contains("dn=Big%20Buck%20Bunny"))
        assertTrue(magnet.contains("custom.tracker.org"))
        assertTrue(magnet.contains("tracker.opentrackr.org"))
        server.shutdown()
    }

    @Test
    fun torrentStreamRouteRequiresAValidHashAndCapabilityToken() {
        val hash = "0123456789abcdef0123456789abcdef01234567"
        val token = "a".repeat(64)
        val parsed = parseTorrentStreamTarget("/stream/$hash/$token?start=0")
        assertEquals(hash, parsed?.infoHash)
        assertEquals(token, parsed?.token)
        assertNull(parseTorrentStreamTarget("/stream/$hash"))
        assertNull(parseTorrentStreamTarget("/stream/$hash/${"g".repeat(64)}"))
        assertNull(parseTorrentStreamTarget("/stream/$hash/$token/extra"))
    }

    @Test
    fun globalP2pTransportMergesDhtPeerEndpoints() {
        val transport = GlobalP2pTransport()
        transport.registerPeerCandidate(
            PeerEndpointCandidate(
                nodeId = "node_alpha_123",
                displayName = "Alpha",
                lanIp = "192.168.1.25",
                lanPort = 42420,
                publicIp = null,
                publicPort = 0,
                onionAddress = "alpha1234567890.onion",
                publicKeyHex = "node_alpha_123"
            )
        )
        transport.registerPeerCandidate(
            PeerEndpointCandidate(
                nodeId = "node_alpha_123",
                displayName = "Alpha",
                lanIp = null,
                lanPort = 0,
                publicIp = "203.0.113.42",
                publicPort = 51820,
                onionAddress = null,
                publicKeyHex = "abcdef1234567890abcdef1234567890"
            )
        )
        val merged = transport.dhtPeers["node_alpha_123"]!!
        assertEquals("192.168.1.25", merged.lanIp)
        assertEquals("203.0.113.42", merged.publicIp)
        assertEquals(51820, merged.publicPort)
        assertEquals("abcdef1234567890abcdef1234567890", merged.publicKeyHex)
        transport.shutdown()
    }
}
