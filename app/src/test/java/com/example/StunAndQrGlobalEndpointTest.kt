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
        createdAt = 1_700_000_000_000L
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
}
