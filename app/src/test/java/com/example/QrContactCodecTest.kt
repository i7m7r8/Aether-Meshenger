package com.example

import com.example.data.local.LocalIdentityEntity
import com.example.p2p.QrContactCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QrContactCodecTest {

    private fun sampleIdentity() = LocalIdentityEntity(
        id = 1,
        nodeId = "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        onionAddress = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
        displayName = "Alice Sovereign",
        bio = "P2P Mesh",
        publicKeyHex = "04deadbeefcafe1234567890",
        pqKemPublicKeyHex = "pq768deadbeef",
        fingerprint = "FP-1122-3344",
        listenPort = 42420,
        createdAt = 1_700_000_000_000L
    )

    @Test
    fun normalQrIncludesLanIpAndOnionAndRoundTripsCleanly() {
        val identity = sampleIdentity()
        val uri = QrContactCodec.buildContactUri(
            identity = identity,
            lanIp = "192.168.1.77",
            listenPort = 42420,
            realOnionAddress = identity.onionAddress,
            paranoidQr = false
        )

        val parsed = QrContactCodec.parseContactUri(uri)
        assertNotNull(parsed)
        parsed!!
        assertFalse(parsed.isParanoidQr)
        assertEquals(identity.nodeId, parsed.nodeId)
        assertEquals(identity.displayName, parsed.displayName)
        assertEquals("192.168.1.77", parsed.ipAddress)
        assertEquals(42420, parsed.port)
        assertEquals(identity.onionAddress, parsed.onionAddress)
        assertEquals(identity.publicKeyHex, parsed.publicKeyHex)
        assertEquals(identity.fingerprint, parsed.fingerprint)
    }

    @Test
    fun paranoidQrStripsLanIpAndForcesOnionMode() {
        val identity = sampleIdentity()
        val uri = QrContactCodec.buildContactUri(
            identity = identity,
            lanIp = "192.168.1.77",
            listenPort = 49152,
            realOnionAddress = identity.onionAddress,
            paranoidQr = true
        )

        assertFalse("Paranoid QR must never contain clearnet LAN IP", uri.contains("192.168.1.77"))
        val parsed = QrContactCodec.parseContactUri(uri)
        assertNotNull(parsed)
        parsed!!
        assertTrue(parsed.isParanoidQr)
        assertNull(parsed.ipAddress)
        assertEquals(42420, parsed.port)
        assertEquals(identity.onionAddress, parsed.onionAddress)
    }

    @Test
    fun rejectsQrEndpointsThatCouldTriggerDnsOrUnsafeLocalConnections() {
        val base = "aethermesh://peer?v=1&mode=normal&id=node123&port=42420&onion=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"

        assertNull(QrContactCodec.parseContactUri("$base&ip=peer.example"))
        assertNull(QrContactCodec.parseContactUri("$base&ip=127.0.0.1"))
        assertNull(QrContactCodec.parseContactUri("$base&ip=0.0.0.0"))
        assertNull(QrContactCodec.parseContactUri("$base&ip=169.254.169.254"))
        assertNull(QrContactCodec.parseContactUri("$base&ip=192.168.001.2"))
        assertNull(QrContactCodec.parseContactUri(base.replace("port=42420", "port=65536") + "&ip=192.168.1.2"))
        assertNull(QrContactCodec.parseContactUri(base.replace("port=42420", "port=0") + "&ip=192.168.1.2"))
        assertNull(QrContactCodec.parseContactUri("aether://node123@peer.example:42420"))
        assertNull(QrContactCodec.parseContactUri("aether://node123@192.168.1.2:65536"))
        assertNull(QrContactCodec.parseContactUri(base.replace("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", "attacker.example")))
        assertNull(QrContactCodec.parseContactUri(base.replace("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", "short.onion")))
        assertNull(QrContactCodec.parseContactUri("$base&port=42420"))
        assertNull(QrContactCodec.parseContactUri("aether://node123@attacker.example.onion:42420"))
        assertNull(QrContactCodec.parseContactUri("aethermesh://peer?" + "x".repeat(2_049)))
    }

    @Test
    fun multiaddrUriParsesNormalAndOnionCorrectly() {
        val lan = QrContactCodec.parseContactUri("aether://node12345@10.0.0.5:43000")
        assertNotNull(lan)
        assertFalse(lan!!.isParanoidQr)
        assertEquals("10.0.0.5", lan.ipAddress)
        assertEquals(43000, lan.port)

        val onion = QrContactCodec.parseContactUri("aether://node12345@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:42420")
        assertNotNull(onion)
        assertTrue(onion!!.isParanoidQr)
        assertNull(onion.ipAddress)
        assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", onion.onionAddress)
    }
}
